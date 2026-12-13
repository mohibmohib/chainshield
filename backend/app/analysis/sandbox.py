import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run_sandboxed_command(
    command: list[str],
    *,
    source_filename: str,
    source_bytes: bytes,
    timeout_seconds: int,
) -> subprocess.CompletedProcess[str]:
    """Execute an analyzer CLI in an isolated temporary directory with a stripped environment.

    Never invokes a shell and never forwards application secrets or database credentials.
    """
    safe_name = Path(source_filename).name
    venv_bin = str(Path(sys.executable).parent)
    base_path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    effective_path = f"{venv_bin}{os.pathsep}{base_path}" if venv_bin not in base_path else base_path

    with tempfile.TemporaryDirectory(prefix="chainshield_sandbox_") as tmpdir:
        work_dir = Path(tmpdir)
        contract_path = work_dir / safe_name
        contract_path.write_bytes(source_bytes)

        minimal_env: dict[str, str] = {
            "PATH": effective_path,
            "HOME": str(work_dir),
            "TMPDIR": str(work_dir),
            "TEMP": str(work_dir),
            "TMP": str(work_dir),
        }
        # Preserve non-secret OS/profile paths needed by solc-select and Windows subprocesses.
        for key in ("USERPROFILE", "SYSTEMROOT", "COMSPEC", "APPDATA", "LOCALAPPDATA", "SOLC_VERSION"):
            val = os.environ.get(key)
            if val:
                minimal_env[key] = val

        # Resolve executable from venv Scripts/bin if present
        exe_name = command[0]
        venv_exe = Path(venv_bin) / (f"{exe_name}.exe" if os.name == "nt" else exe_name)
        resolved_exe = str(venv_exe) if venv_exe.is_file() else exe_name

        resolved_cmd = [resolved_exe] + [
            str(contract_path) if arg == "{CONTRACT_PATH}" else arg for arg in command[1:]
        ]

        return subprocess.run(
            resolved_cmd,
            cwd=str(work_dir),
            env=minimal_env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
