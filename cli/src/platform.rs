//! Commands available on a workstation with just the CLI. No daemon socket,
//! device credentials, or implicit privilege elevation.

use crate::args::Global;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

pub const CLUSTER_HELP: &str = "\
usage: kub0 cluster install --context NAME --installer FILE [--deploy]
       kub0 cluster verify --context NAME [--json] [--timeout SECS]

Use your own kubectl context. Download and review the Bash installer first:
https://kub0.ai/get-started#kubernetes
The installer runs with --plan unless you pass --deploy. Only --deploy may
start device authorization and change the cluster. Installer output is text.
Verify reads the security/vigiles-probe DaemonSet once. Exit 1 if it is
unavailable or still rolling out. Check the first event in Hunt separately.
";

pub const ORG_HELP: &str = "\
usage: kub0 org members [--open] [--json]
       kub0 org switch [--open] [--json]

Print a link to Settings. Add --open to launch it with xdg-open. Sign in,
check the active organization and complete the action in your browser.
These commands leave the endpoint daemon's enrollment unchanged.
";

pub const ASSAY_HELP: &str = "\
usage: kub0 assay lookup HASH [--json] [--timeout SECS]

Send a hexadecimal MD5, SHA-1 or SHA-256 digest to the public Assay API
using curl. Only use hashes you can disclose. No upload or submission.
Exit 1 if no public report is available or the request fails.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Install {
        context: String,
        installer: String,
        deploy: bool,
    },
    Verify {
        context: String,
    },
    Settings {
        section: &'static str,
        open: bool,
    },
    Lookup(String),
}

fn valid_digest(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse(verb: &str, words: &[String], g: &Global) -> Result<Action, String> {
    if g.target.is_some() || g.socket.is_some() {
        return Err(format!("{verb} does not use a daemon socket"));
    }
    let args: Vec<_> = words.iter().map(String::as_str).collect();
    match (verb, &args[..]) {
        ("org", [cmd @ ("members" | "switch"), rest @ ..]) if matches!(rest, [] | ["--open"]) => {
            Ok(Action::Settings {
                section: if *cmd == "members" {
                    "members"
                } else {
                    "organization"
                },
                open: !rest.is_empty(),
            })
        }
        ("assay", ["lookup", digest]) if valid_digest(digest) => {
            Ok(Action::Lookup(digest.to_ascii_lowercase()))
        }
        ("cluster", [cmd @ ("install" | "verify"), rest @ ..]) => {
            let install = *cmd == "install";
            if install && g.json {
                return Err("cluster install produces installer text only, remove --json".into());
            }
            let mut context = None;
            let mut installer = None;
            let mut deploy = false;
            let mut args = rest.iter().copied();
            while let Some(flag) = args.next() {
                let value = |s: &&str| {
                    !s.trim().is_empty() && !s.starts_with('-') && !s.contains(char::is_control)
                };
                match flag {
                    "--context" if context.is_none() => {
                        context = Some(
                            args.next()
                                .filter(value)
                                .ok_or("--context needs a name")?
                                .to_owned(),
                        )
                    }
                    "--installer" if install && installer.is_none() => {
                        installer = Some(
                            args.next()
                                .filter(value)
                                .ok_or("--installer needs a file")?
                                .to_owned(),
                        )
                    }
                    "--deploy" if install && !deploy => deploy = true,
                    _ => {
                        return Err("unexpected or repeated option, see kub0 cluster --help".into())
                    }
                }
            }
            let context = context.ok_or("specify your kubectl context with --context NAME")?;
            if install {
                let installer =
                    installer.ok_or("specify a reviewed installer with --installer FILE")?;
                Ok(Action::Install {
                    context,
                    installer,
                    deploy,
                })
            } else {
                Ok(Action::Verify { context })
            }
        }
        ("assay", _) => {
            Err("use kub0 assay lookup with one hexadecimal MD5, SHA-1 or SHA-256 hash".into())
        }
        _ => Err(format!("see kub0 {verb} --help for usage")),
    }
}

pub fn run(action: Action, g: &Global) -> i32 {
    let result = match action {
        Action::Install {
            context,
            installer,
            deploy,
        } => install(&context, &installer, deploy),
        Action::Verify { context } => verify(&context, g),
        Action::Settings { section, open } => settings(section, open, g.json),
        Action::Lookup(digest) => lookup(&digest, g),
    };
    match result {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("kub0: {message}");
            1
        }
    }
}

fn install(context: &str, path: &str, deploy: bool) -> Result<(), &'static str> {
    // Older installers ignored unknown flags, even --plan. Check compatibility
    // and pass those same bytes to Bash. The marker does not authenticate a file.
    const MAX: u64 = 1024 * 1024;
    const READ: &str = "expected a readable local Hunt installer file";
    if !std::path::Path::new(path).is_file() {
        return Err(READ);
    }
    let mut script = String::new();
    std::fs::File::open(path)
        .map_err(|_| READ)?
        .take(MAX + 1)
        .read_to_string(&mut script)
        .map_err(|_| READ)?;
    if script.len() as u64 > MAX
        || !script
            .lines()
            .take(5)
            .any(|line| line == "# kub0-hunt-installer: 1")
    {
        return Err("unsupported installer, download and review the current file at https://kub0.ai/install");
    }
    let mode = if deploy { "--deploy" } else { "--plan" };
    let mut bash = Command::new("bash")
        .args([
            "--noprofile",
            "--norc",
            "-s",
            "--",
            "--context",
            context,
            mode,
        ])
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| "could not start bash")?;
    let sent = bash.stdin.take().unwrap().write_all(script.as_bytes());
    let status = bash.wait().map_err(|_| "could not wait for installer")?;
    if sent.is_err() || !status.success() {
        return Err("Hunt installer failed");
    }
    Ok(())
}

const HUNT: &str = "https://app.kub0.ai/dashboard/hunt";

fn verify(context: &str, g: &Global) -> Result<(), &'static str> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            context,
            "--namespace",
            "security",
            &format!("--request-timeout={}s", g.timeout.as_secs()),
            "get",
            "daemonset",
            "vigiles-probe",
            "-o",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "could not run kubectl")?;
    if !output.status.success() {
        return Err(
            "cannot read security/vigiles-probe, check the context, access and installation",
        );
    }
    let ds: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| "invalid kubectl response")?;
    let status = &ds["status"];
    let generation = ds["metadata"]["generation"]
        .as_u64()
        .ok_or("missing DaemonSet generation")?;
    let desired = status["desiredNumberScheduled"].as_u64().unwrap_or(0);
    let ready = status["numberReady"].as_u64().unwrap_or(0);
    let updated = status["updatedNumberScheduled"].as_u64().unwrap_or(0);
    let healthy = desired > 0
        && ready == desired
        && updated == desired
        && ds["metadata"]["deletionTimestamp"].is_null()
        && status["observedGeneration"]
            .as_u64()
            .is_some_and(|n| n >= generation);
    if g.json {
        println!(
            "{}",
            json!({"context":context, "namespace":"security", "daemonset":"vigiles-probe",
            "desired":desired, "ready":ready, "updated":updated, "rollout_ready":healthy,
            "hunt_url": HUNT})
        );
    } else {
        println!(
            "{context} · security/vigiles-probe · {ready}/{desired} ready · {updated} updated"
        );
        if healthy {
            println!(
                "Rollout ready. Check for a first event in the intended organization at {HUNT}"
            );
        }
    }
    if healthy {
        Ok(())
    } else {
        Err("Hunt probe rollout is not ready")
    }
}

fn settings(section: &str, open: bool, json: bool) -> Result<(), &'static str> {
    let url = format!("https://app.kub0.ai/dashboard/settings#{section}");
    let launched = open
        && Command::new("xdg-open")
            .arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    if json {
        println!("{}", json!({"url":url, "launched":launched}));
    } else {
        println!("{url}");
        println!(
            "Sign in and complete the action in Settings. Endpoint enrollment stays unchanged."
        );
    }
    if open && !launched {
        return Err("xdg-open failed, open the link in your browser");
    }
    Ok(())
}

fn lookup(hash: &str, g: &Global) -> Result<(), &'static str> {
    let url = format!("https://api.kub0.io/detonate/api/samples/{hash}");
    // Disable ~/.curlrc first, never follow redirects, and do not forward
    // response bodies or child diagnostics to the terminal.
    let output = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--max-time",
            &g.timeout.as_secs().to_string(),
            "--max-filesize",
            "4194304",
            "--proto",
            "=https",
            "--write-out",
            "\n%{http_code}",
            &url,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "could not run curl")?;
    if !output.status.success() {
        return Err("Assay request failed, check connectivity and timeout");
    }
    const INVALID: &str = "invalid Assay response";
    let (body, status) = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|s| s.rsplit_once('\n'))
        .ok_or(INVALID)?;
    match status {
        "200" => (),
        "404" => return Err("no public Assay report found for this hash"),
        "429" => return Err("Assay rate limit reached, try again later"),
        _ => return Err("could not retrieve a public Assay report"),
    }
    let result: Value = serde_json::from_str(body).map_err(|_| INVALID)?;
    let sample = result.get("sample").unwrap_or(&result);
    let field = match hash.len() {
        32 => "md5",
        40 => "sha1",
        _ => "sha256",
    };
    let sha = sample["sha256"]
        .as_str()
        .filter(|s| s.len() == 64 && valid_digest(s))
        .ok_or(INVALID)?
        .to_ascii_lowercase();
    if !sample[field]
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(hash))
    {
        return Err("Assay returned a different sample");
    }
    let verdict = sample["resolved_verdict"]
        .as_str()
        .filter(|v| matches!(*v, "malicious" | "suspicious" | "clean" | "unknown"))
        .unwrap_or("unknown");
    let url = format!("https://app.kub0.ai/dashboard/assay#{sha}");
    if g.json {
        println!("{}", json!({"sha256":sha,"verdict":verdict,"url":url}));
    } else {
        println!("SHA-256  {sha}\nVerdict  {verdict}\n{url}");
    }
    Ok(())
}
