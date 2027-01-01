"""Rehearse the two local crates offline, without a registry or a publish step."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent


def cargo(*args, cwd=root):
    subprocess.run(["cargo", *args, "--offline"], cwd=cwd, check=True)


metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=root
))
target = Path(metadata["target_directory"])
packages = {p["name"]: p["name"] + "-" + p["version"] for p in metadata["packages"]}
sm9 = packages["gmkit-sm9"]
kit = packages["gmkit"]

# Cargo checks even optional versioned path dependencies against the registry
# while normalizing a manifest. Use the same path as Cargo.lock during packaging.
# The separate consumer below will use only the two actual archives.
cargo("package", "--locked", "-p", "gmkit-sm9")
patch = "patch.crates-io.gmkit-sm9.path=" + json.dumps(str(root / "gmkit-sm9"))
cargo("package", "--locked", "-p", "gmkit", "--config", patch)

with tempfile.TemporaryDirectory(prefix="gmkit-packages-") as temp:
    app = Path(temp)
    for package in (sm9, kit):
        subprocess.run(["tar", "-xzf", target / "package" / (package + ".crate")], cwd=app, check=True)

    # The consumer sees only the extracted crates and cached external dependencies.
    (app / ".cargo").mkdir()
    (app / ".cargo/config.toml").write_text(
        f'[patch.crates-io]\ngmkit-sm9 = {{ path = "{sm9}" }}\n', encoding="utf-8"
    )
    (app / "Cargo.toml").write_text(f"""[package]
name = "consume-gmkit"
version = "0.1.0"
edition = "2024"
[dependencies]
gmkit = {{ path = "{kit}" }}
""", encoding="utf-8")
    (app / "src").mkdir()
    (app / "src/main.rs").write_text("""use gmkit::{sm2::PrivateKey, hybrid, sm9::EncMaster};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = PrivateKey::generate()?;
    let envelope = hybrid::seal(&key.public_key(), b"ok", b"example")?;
    assert_eq!(hybrid::open(&key, &envelope, b"example")?.as_slice(), b"ok");
    let authority = EncMaster::generate()?;
    let bob = authority.extract(b"Bob")?;
    let sealed = authority.encapsulate(b"Bob", 32, false)?;
    assert_eq!(sealed.secret, bob.decapsulate(b"Bob", &sealed.ciphertext, 32)?);
    Ok(())
}
""", encoding="utf-8")
    os.environ["CARGO_TARGET_DIR"] = str(target / "package-check")
    cargo("run", "--release", cwd=app)
    cargo("test", "--release", cwd=app / kit)
    print("Packaged Rust consumer passed SM2/4 hybrid, SM9 KEM and standalone tests")
