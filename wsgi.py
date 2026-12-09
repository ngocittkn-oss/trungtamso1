import shutil
import subprocess

from app import app, init_database

for tool in ("pg_dump", "pg_restore"):
    tool_path = shutil.which(tool)
    if tool_path:
        try:
            result = subprocess.run(
                [tool_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False
            )
            app.logger.info(
                "RUNTIME CHECK %s: %s",
                tool,
                result.stdout.strip() or result.stderr.strip()
            )
        except Exception:
            app.logger.exception("RUNTIME CHECK %s failed", tool)
    else:
        app.logger.warning("RUNTIME CHECK %s: NOT FOUND", tool)

init_database()
