import os
import pathlib
import socket
import subprocess
import sys
import textwrap
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "linux"))
import egress_check as ec  # noqa: E402

LINUX = sys.platform.startswith("linux") and os.path.exists("/proc/self/net/tcp")


class Decode(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(ec.decode_addr("0100007F:1F90"), ("127.0.0.1", 8080))
        self.assertEqual(ec.decode_addr("00000000:0050"), ("0.0.0.0", 80))
        self.assertEqual(ec.decode_addr("0301A8C0:01BB"), ("192.168.1.3", 443))

    def test_ipv6_loopback_and_mapped(self):
        ip, port = ec.decode_addr("00000000000000000000000001000000:0050")
        self.assertEqual(port, 80)
        self.assertTrue(ec.is_loopback(ip), ip)
        ip, _ = ec.decode_addr("0000000000000000FFFF00000100007F:0050")
        self.assertTrue(ec.is_loopback(ip), ip)
        ip, _ = ec.decode_addr("0000000000000000FFFF000001020304:0050")  # ::ffff:4.3.2.1
        self.assertFalse(ec.is_loopback(ip), ip)
        ip, _ = ec.decode_addr("B80D0120000000000000000001000000:01BB")  # 2001:db8::1
        self.assertFalse(ec.is_loopback(ip), ip)

    def test_garbage_is_refused(self):
        with self.assertRaises(ValueError):
            ec.decode_addr("0102:0050")


class Classify(unittest.TestCase):
    LO = ("127.0.0.1", 9)
    ANY = ("0.0.0.0", 0)
    OUT = ("203.0.113.5", 443)

    def test_tcp(self):
        self.assertEqual(ec.classify("tcp", self.LO, self.ANY, "0A"), [])
        self.assertEqual(ec.classify("tcp", self.LO, self.LO, "01"), [])
        self.assertTrue(ec.classify("tcp", ("0.0.0.0", 80), self.ANY, "0A"))
        self.assertTrue(ec.classify("tcp", self.LO, self.OUT, "01"))
        self.assertTrue(ec.classify("tcp", self.LO, self.OUT, "02"))  # connect in progress
        self.assertTrue(ec.classify("tcp", ("192.168.1.3", 80), self.ANY, "0A"))

    def test_udp_is_flagged_unless_loopback(self):
        self.assertEqual(ec.classify("udp", self.LO, self.ANY, "07"), [])
        self.assertTrue(ec.classify("udp", ("0.0.0.0", 5353), self.ANY, "07"))
        self.assertTrue(ec.classify("udp", self.LO, self.OUT, "01"))


@unittest.skipUnless(LINUX, "needs Linux /proc")
class Live(unittest.TestCase):
    def spawn(self, host):
        code = textwrap.dedent(f"""
            import socket, sys
            s = socket.socket(); s.bind(({host!r}, 0)); s.listen(1)
            print("ready", flush=True); sys.stdin.read()
        """)
        p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.stdin.close(), p.stdout.close(), p.wait(5)))
        self.assertEqual(p.stdout.readline().strip(), "ready")
        return p

    def test_a_loopback_only_process_passes(self):
        p = self.spawn("127.0.0.1")
        rows, problems = ec.check_pid(p.pid)
        self.assertEqual(problems, [])
        self.assertTrue(any(r[3] == "0A" for r in rows), rows)

    def test_a_process_listening_on_all_interfaces_is_caught(self):
        p = self.spawn("0.0.0.0")
        _, problems = ec.check_pid(p.pid)
        self.assertTrue(any("non-loopback" in x for x in problems), problems)

    def test_the_cli_exit_codes(self):
        script = str(pathlib.Path(ec.__file__))
        good, bad = self.spawn("127.0.0.1"), self.spawn("0.0.0.0")
        self.assertEqual(subprocess.run([sys.executable, script, str(good.pid)],
                                        capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run([sys.executable, script, str(bad.pid)],
                                        capture_output=True).returncode, 1)
        self.assertEqual(subprocess.run([sys.executable, script], capture_output=True).returncode, 2)
        self.assertEqual(subprocess.run([sys.executable, script, "x"], capture_output=True).returncode, 2)
        self.assertEqual(subprocess.run([sys.executable, script, "999999999"],
                                        capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
