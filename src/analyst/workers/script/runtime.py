import contextlib
import faulthandler
import os
import threading
import traceback
from pathlib import Path
from typing import TextIO


def execute_model_script(
    script_call_paths: dict,  # ScriptCallPaths
    content_dir: Path,
    script_wall_s: float,
    extra_namespace: dict[str, object],
) -> bool:
    source = Path(script_call_paths["source_path"]).read_text(encoding="utf-8")
    namespace = {"__name__": "__main__", "CONTENT_DIR": content_dir, **extra_namespace}
    previous_directory = os.getcwd()
    with (
        open(script_call_paths["stdout_path"], "w", encoding="utf-8") as stdout_file,
        open(script_call_paths["stderr_path"], "w", encoding="utf-8") as stderr_file,
    ):
        watchdog = threading.Timer(script_wall_s, _stop_timed_out_script, (stdout_file, stderr_file, script_wall_s))
        watchdog.daemon = True
        os.chdir(script_call_paths["data_dir"])
        watchdog.start()
        # sys.exit(0) / sys.exit() 算正常结束，不留 traceback；其余 SystemExit 与未处理异常返回 False。
        try:
            with contextlib.redirect_stdout(stdout_file), contextlib.redirect_stderr(stderr_file):
                exec(compile(source, script_call_paths["source_path"], "exec"), namespace)
        except SystemExit as exception:
            if exception.code not in (0, None):
                traceback.print_exc(file=stderr_file)
                return False
        except BaseException:
            traceback.print_exc(file=stderr_file)
            return False
        finally:
            watchdog.cancel()
            os.chdir(previous_directory)
    return True


def _stop_timed_out_script(stdout_file: TextIO, stderr_file: TextIO, script_wall_s: float) -> None:
    # faulthandler 直接写 fd，先冲掉 Python 层缓冲，避免栈与脚本已有输出交错。
    stdout_file.flush()
    stderr_file.flush()
    faulthandler.dump_traceback(file=stderr_file, all_threads=True)
    stderr_file.write(f"script exceeded script_wall_s={script_wall_s}s; watchdog terminated the process\n")
    stderr_file.flush()
    os._exit(1)
