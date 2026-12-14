//! Runs the experiment, small: every check must hold. Needs
//! Hypervisor.framework, like the other VM tests.

use std::process::Command;

#[test]
fn every_check_holds() {
    let exe = env!("CARGO_BIN_EXE_vm-memory");
    let entitlements = concat!(env!("CARGO_MANIFEST_DIR"), "/../../entitlements.plist");
    let signed = Command::new("codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--entitlements",
            entitlements,
            exe,
        ])
        .output()
        .expect("run codesign");
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );

    let run = Command::new(exe)
        .arg("--quick")
        .output()
        .expect("run vm-memory");
    let report = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "{report}{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let held = report
        .lines()
        .filter(|line| line.contains(" | yes | "))
        .count();
    assert_eq!(held, 9, "{report}");
    assert!(!report.contains("**no**"), "{report}");
}
