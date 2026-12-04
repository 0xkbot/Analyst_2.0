import argparse
import sys
from pathlib import Path

from analyst.core.store.content import ensure_script_call_paths
from analyst.workers.script.runtime import execute_model_script

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--content-dir", type=Path, required=True)
    parser.add_argument("--script-wall-s", type=float, required=True)
    arguments = parser.parse_args()
    sys.exit(0 if execute_model_script(ensure_script_call_paths(arguments.work_dir), arguments.content_dir,
                                       arguments.script_wall_s, {}) else 1)
