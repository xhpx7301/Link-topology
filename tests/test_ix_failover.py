import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(os.name == "posix", "the forwarding controller runs on Linux")
class IxFailoverTests(unittest.TestCase):
    def setUp(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "link-ix-failover.py"
        spec = importlib.util.spec_from_file_location("ix_failover", script)
        self.agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.agent)

    def test_observe_failover_both_down_and_manual_return(self):
        agent = self.agent
        peers = {"192.0.2.1": False, "198.51.100.1": True}
        config = {"mode": "observe", "service_port": 49912, "echo_port": 18707,
                  "primary": {"host": "192.0.2.1"}, "backup": {"host": "198.51.100.1"}}
        installed = False
        changes = []
        now = 600

        def apply(rules):
            nonlocal installed
            changes.append(rules)
            installed = "dnat" in rules

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(agent, "verify_realm", return_value=("/system.slice/realm.service", 7)), \
                patch.object(agent, "table_installed", side_effect=lambda: installed), \
                patch.object(agent, "check_path", side_effect=lambda address, *_: peers[address]), \
                patch.object(agent, "apply_rules", side_effect=apply), \
                patch.object(agent, "report"), patch.object(agent.time, "time", side_effect=lambda: now):
            state = Path(directory) / "state.json"

            def tick(times=1, **kwargs):
                nonlocal now
                for _ in range(times):
                    now += 5
                    agent.run(config, state, **kwargs)
                return agent.read_json(state)

            self.assertEqual(tick(2)["decision"], "hold")
            self.assertEqual(tick()["decision"], "failover")
            self.assertFalse(changes)
            config["mode"] = "auto"
            self.assertEqual(tick()["active"], "backup")
            self.assertIn('socket cgroupv2 level 2 "/system.slice/realm.service"', changes[0])
            self.assertIn("udp dport 49912 dnat to 198.51.100.1:49912", changes[0])
            peers["198.51.100.1"] = False
            self.assertEqual(tick(3)["decision"], "both-down")
            self.assertEqual(len(changes), 1)
            with self.assertRaisesRegex(RuntimeError, "consecutive healthy"):
                tick(return_primary=True)
            peers["192.0.2.1"] = True
            self.assertEqual(tick(12)["active"], "backup")
            self.assertEqual(tick(return_primary=True)["active"], "primary")
            self.assertEqual(len(changes), 2)

    def test_web_command_rechecks_health_and_is_idempotent(self):
        agent = self.agent
        state = {"active": "primary", "selected": "primary", "streaks": {"primary": 12, "backup": 2}}
        config = {"mode": "auto"}
        command = {"id": "1" * 32, "target": "backup", "expires_at": 630}

        with tempfile.TemporaryDirectory() as directory, patch.object(agent.time, "time", return_value=610), \
                patch.object(agent, "table_installed", return_value=False), patch.object(agent, "apply_rules") as apply:
            path = Path(directory) / "state.json"
            rules = lambda _: "backup transaction"
            self.assertTrue(agent.execute_command(config, path, state, command, rules))
            self.assertEqual(state["command_result"]["state"], "unhealthy")
            apply.assert_not_called()
            state["streaks"]["backup"] = 3
            self.assertFalse(agent.execute_command(config, path, state, command, rules))
            self.assertTrue(agent.execute_command(config, path, state, {**command, "id": "2" * 32}, rules))
            apply.assert_called_once_with("backup transaction")
            self.assertEqual(agent.read_json(path)["active"], "backup")
            self.assertTrue(agent.execute_command(config, path, state, {"id": "3" * 32, "target": "primary", "expires_at": 613}, rules))
            self.assertEqual(state["command_result"]["state"], "expired")
            self.assertEqual(state["active"], "backup")


if __name__ == "__main__":
    unittest.main()
