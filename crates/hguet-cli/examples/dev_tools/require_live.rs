//! Exercise actual skip paths without treating unavailable live isolation as PASS.
//! The child probes are temporary legacy drivers until their native port.
use super::{require, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Pass,
    Fail,
    Skip,
}

fn classify(relaxed: &Output, strict: &Output) -> Status {
    let loose = String::from_utf8_lossy(&relaxed.stdout);
    let hard = String::from_utf8_lossy(&strict.stdout);
    if !loose.contains("SKIP:") {
        // A genuine unexpected failure is not an unavailable skip path.
        return if relaxed.status.success() && strict.status.success() {
            Status::Skip
        } else {
            Status::Fail
        };
    }
    if relaxed.status.code() == Some(0)
        && loose.contains("NOT a pass")
        && strict.status.code() == Some(1)
        && hard.contains("FAIL: required live")
    {
        Status::Pass
    } else {
        Status::Fail
    }
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn execute(root: &Path, command: &[PathBuf], strict: bool) -> Result<Output> {
    let mut cmd = Command::new("timeout");
    cmd.args(["--kill-after=5s", "120s"])
        .args(command)
        .current_dir(root)
        .env_remove("HGUET_REQUIRE_LIVE");
    if strict {
        cmd.env("HGUET_REQUIRE_LIVE", "1");
    }
    Ok(cmd.output()?)
}

fn check(root: &Path, name: &str, command: Option<Vec<PathBuf>>) -> Result<Status> {
    let Some(command) = command else {
        println!("SKIP: {name} -- cannot force skip path; NOT a pass");
        return Ok(Status::Skip);
    };
    let relaxed = execute(root, &command, false)?;
    let strict = execute(root, &command, true)?;
    let status = classify(&relaxed, &strict);
    println!(
        "{status:?}: {name} -- relaxed={:?}, strict={:?}",
        relaxed.status.code(),
        strict.status.code()
    );
    for output in [&relaxed, &strict] {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        println!("{}", stdout.trim());
        if !stderr.is_empty() {
            eprintln!("{}", stderr.trim());
        }
    }
    Ok(status)
}

pub(super) fn run(root: &Path) -> Result<()> {
    require(cfg!(target_os = "linux"), "require-live probe needs Linux")?;
    let root = root.canonicalize()?;
    let interpreter = which("python3").ok_or("temporary legacy probe interpreter unavailable")?;
    let uid = Command::new("id").arg("-u").output()?;
    require(uid.status.success(), "could not determine effective UID")?;
    let uid = String::from_utf8(uid.stdout)?.trim().parse::<u32>()?;
    let user_probe = vec![
        interpreter.clone(),
        root.join("scripts/check_signer_admission_users.py"),
    ];
    let multi = if uid == 0 {
        which("setpriv").map(|tool| {
            let mut argv = vec![tool];
            argv.extend(
                ["--reuid", "65534", "--regid", "65534", "--clear-groups"].map(PathBuf::from),
            );
            argv.extend(user_probe);
            argv
        })
    } else {
        Some(user_probe)
    };
    let bwrap = PathBuf::from("/usr/bin/bwrap");
    let sandbox = bwrap.is_file().then(|| {
        let mut argv = vec![bwrap];
        argv.extend(
            [
                "--unshare-user",
                "--disable-userns",
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
            ]
            .map(PathBuf::from),
        );
        argv.push(interpreter);
        argv.push(root.join("scripts/check_signer_sandbox_runtime.py"));
        argv
    });
    let results = [
        check(&root, "multi-UID test without root", multi)?,
        check(
            &root,
            "sandbox runtime without nested user namespaces",
            sandbox,
        )?,
    ];
    let strict = std::env::var("HGUET_REQUIRE_LIVE").as_deref() == Ok("1");
    require(
        !results.contains(&Status::Fail) && (!strict || !results.contains(&Status::Skip)),
        "required live skip-path verification failed",
    )?;
    if results.iter().all(|result| *result == Status::Pass) {
        println!("PASS: HGUET_REQUIRE_LIVE=1 makes skipped live security tests fail");
    } else {
        println!("INCOMPLETE: at least one forced skip path unavailable; NOT a pass");
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn output(code: i32, stdout: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn strict_skip_is_failure_not_pass() {
        let relaxed = output(0, "SKIP: unavailable; NOT a pass");
        let strict = output(1, "FAIL: required live");
        assert_eq!(classify(&relaxed, &strict), Status::Pass);
        assert_eq!(
            classify(&relaxed, &output(0, "SKIP: unavailable")),
            Status::Fail
        );
        assert_eq!(
            classify(&output(0, "PASS: ran live"), &output(0, "PASS: ran live")),
            Status::Skip
        );
        assert_eq!(classify(&output(124, ""), &strict), Status::Fail);
        assert_eq!(
            classify(&output(0, "SKIP: unavailable"), &strict),
            Status::Fail
        );
    }
}
