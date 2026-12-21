import copy, json, pathlib, sys, unittest

sys.path[:0] = [str(pathlib.Path(__file__).parent / p) for p in ("source/runner-content", "source/runner-content/lib")]
from dsmack_compose_contract.lowering import lower, render_compose_file
from dsmack_compose_contract.manifest import validate_manifest_bytes
from dsmack_compose_runner.lifecycle import parser_validate
from test_dstack_app_compose import COMPOSE, DSMACK


class Parser:
    """Stands in for `docker compose config`: answers with the rendered compose."""
    def __init__(self, out):
        self.out = out

    def __getattr__(self, name):
        return "/unused"

    def run(self, argv, timeout_s):
        return 0, self.out, b""


def validate(**fields):
    raw = copy.deepcopy(DSMACK)
    raw.update(manifest_version=4, name="worker", docker_compose_file=COMPOSE, allowed_envs=[], **fields)
    manifest, summary = validate_manifest_bytes(json.dumps(raw).encode())
    lowered = lower(manifest, summary["manifest_sha256"], daemon_endpoint="unix:///run/docker.sock", run_id="test")
    return parser_validate(Parser(render_compose_file(manifest, lowered).encode()), lowered, lowered["project_name"])


class FileSlotMounts(unittest.TestCase):
    # #188/#189: file-slot mounts carry `segment`, not `slot`.
    def test_workload_file_slot(self):
        slot = {"slot": "turn", "target": "/workspace/inputs/turn.json", "max_bytes": 4096, "mode": "ro", "audience": "workload"}
        self.assertEqual(validate(allowed_files=[slot]), {"services": ["worker"]})

    def test_opaque_user_config(self):
        inputs = copy.deepcopy(DSMACK["runtime_inputs"])
        inputs["user_config"] = {"mode": "opaque-file", "max_bytes": 4096}
        self.assertEqual(validate(runtime_inputs=inputs), {"services": ["worker"]})


if __name__ == "__main__":
    unittest.main()
