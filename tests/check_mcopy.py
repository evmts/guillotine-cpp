"""Build and kill MCOPY mutants in a temporary Cloudflare source copy."""
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(root, mutant=None):
    subprocess.run(["ninja", "-C", "build", "guillotine_cpp_tests"], cwd=root, check=True)
    result = subprocess.run(["build/guillotine_cpp_tests", "evm_mcopy"], cwd=root,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if mutant is None:
        if result.returncode:
            raise SystemExit(result.stderr)
        print(result.stdout.strip())
    elif result.returncode != 1 or "FAILED: evm_mcopy_snapshot_and_gas" not in result.stderr:
        raise SystemExit(f"{mutant} survived or failed unexpectedly: {result.stderr[:1000]}")
    else:
        print(f"rejected mutant: {mutant}")


mutants = {
    "truncate variable-length copy": ("f->mem + src, n);", "f->mem + src, n - 1);"),
    "undercharge partial words": ("3 * to_words(n)", "3 * (n / 32)"),
    "drop last byte of fast path": ("f->mem + dst, word, 32", "f->mem + dst, word, 31"),
}
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for directory in ("src", "tests"):
        shutil.copytree(directory, root / directory)
    shutil.copy("CMakeLists.txt", root)
    subprocess.run(["cmake", "-B", "build", "-G", "Ninja", "-DGUILLOTINE_LTO=OFF"],
                   cwd=root, check=True)
    run(root)
    path = root / "src/evm/interp.cpp"
    source = path.read_text()
    start = source.index("bool slow_mcopy(")
    end = source.index("bool slow_blockhash(", start)
    handler = source[start:end]
    for label, (old, new) in mutants.items():
        if handler.count(old) != 1:
            raise SystemExit(f"refresh mutation site: {label}")
        path.write_text(source[:start] + handler.replace(old, new) + source[end:])
        run(root, label)
