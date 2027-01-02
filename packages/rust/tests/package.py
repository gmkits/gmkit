"""Rehearse the four local crates offline, without a registry or a publish step."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent
allow_dirty = ("--allow-dirty",) if "--allow-dirty" in sys.argv[1:] else ()


def cargo(*args, cwd=root):
    subprocess.run(["cargo", *args, "--offline"], cwd=cwd, check=True)


metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=root
))
target = Path(metadata["target_directory"])
packages = {p["name"]: p["name"] + "-" + p["version"] for p in metadata["packages"]}
names = ("gmkit-sm9", "gmkit-asn1", "gmkit", "gmkit-message")
message = packages["gmkit-message"]
kit = packages["gmkit"]

# Cargo checks even optional versioned path dependencies against the registry
# while normalizing a manifest. Use the same path as Cargo.lock during packaging.
# The separate consumer below uses only extracted archives.
for name in names:
    dependencies = {
        "gmkit": ("gmkit-sm9",),
        "gmkit-message": ("gmkit", "gmkit-sm9", "gmkit-asn1"),
    }.get(name, ())
    args = []
    for dep in dependencies:
        args.extend(["--config", f"patch.crates-io.{dep}.path=" + json.dumps(str(root / dep))])
    cargo("package", "--locked", *allow_dirty, "-p", name, *args)

with tempfile.TemporaryDirectory(prefix="gmkit-packages-") as temp:
    app = Path(temp)
    for package in (packages[name] for name in names):
        subprocess.run(["tar", "-xzf", target / "package" / (package + ".crate")], cwd=app, check=True)

    # The consumer sees only the extracted crates and cached external dependencies.
    (app / ".cargo").mkdir()
    (app / ".cargo/config.toml").write_text(
        "[patch.crates-io]\n" + "".join(
            f'{dep} = {{ path = "{packages[dep]}" }}\n' for dep in names[:-1]
        ), encoding="utf-8"
    )
    (app / "Cargo.toml").write_text(f"""[package]
name = "consume-gmkit"
version = "0.1.0"
edition = "2024"
[dependencies]
gmkit = {{ path = "{kit}" }}
gmkit-message = {{ path = "{message}" }}
""", encoding="utf-8")
    (app / "src").mkdir()
    (app / "src/main.rs").write_text("""use gmkit::{sm2::PrivateKey, hybrid, sm9::EncMaster};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let family = gmkit_message::Family::Sm9;
    let digest = gmkit_message::digest(family, b"abc", false)?;
    assert_eq!(gmkit_message::verified_digest(family, &digest, None)?, b"abc");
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
    # Crate archives reset mtimes. A shared target can silently reuse a prior
    # same-version build even when new API methods have been packaged.
    os.environ["CARGO_TARGET_DIR"] = str(app / "target")
    cargo("run", "--release", cwd=app)
    cargo("test", "--release", cwd=app / packages["gmkit-sm9"])
    cargo("test", "--release", cwd=app / packages["gmkit-asn1"])
    cargo("test", "--release", cwd=app / kit)
    cargo("test", "--release", cwd=app / message)
    print("Packaged Rust consumer passed hybrid, KEM, messages and standalone tests")
