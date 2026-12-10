// Farhin launch password. Compile with all root sources and /main:LaunchGateTests; pass a fresh scratch folder.
// Builds a test-only record (never the real one) and checks matching, record validation, lockout and fail-closed.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using FarhinPatch;

class LaunchGateTests
{
    static int count;
    static void Test(string name, Action fn) { fn(); Console.WriteLine("PASS " + name); count++; }
    static void Assert(bool ok, string why) { if (!ok) throw new Exception(why); }
    static void Reject(Action fn) { try { fn(); } catch (Exception) { return; } throw new Exception("Expected rejection"); }

    static byte[] Record(string password, byte[] salt)
    {
        byte[] check;
        using (var kdf = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(password), salt, 600000, HashAlgorithmName.SHA256)) check = kdf.GetBytes(32);
        return Encoding.UTF8.GetBytes("{\"format\":1,\"iterations\":600000,\"salt\":\"" + Convert.ToBase64String(salt) + "\",\"check\":\"" + Convert.ToBase64String(check) + "\"}");
    }

    static int Main(string[] args)
    {
        try
        {
            var root = Path.GetFullPath(args[0]); Directory.CreateDirectory(root);
            Config.StateDir = Path.Combine(root, "state");
            var salt = new byte[32]; for (int i = 0; i < salt.Length; i++) salt[i] = (byte)(i * 7 + 3);
            var check = LaunchGate.Parse(Record("correct horse battery", salt));

            Test("right-password-matches", () => Assert(LaunchGate.Matches(check, "correct horse battery"), "Correct password rejected"));
            Test("wrong-empty-null-and-case-rejected", () => {
                foreach (var bad in new[] { "correct horse batter", "Correct horse battery", "", null, "correct horse battery " })
                    Assert(!LaunchGate.Matches(check, bad), "Accepted: " + bad);
                Assert(!LaunchGate.Matches(null, "correct horse battery"), "Missing record accepted");
                Assert(!LaunchGate.Matches(check, new string('a', 2000)), "Oversized input accepted");
            });
            Test("record-must-be-exact", () => {
                Reject(() => LaunchGate.Parse(Encoding.UTF8.GetBytes("{\"format\":1,\"iterations\":1000,\"salt\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"check\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}")));
                Reject(() => LaunchGate.Parse(Encoding.UTF8.GetBytes("{\"format\":1,\"iterations\":600000,\"salt\":\"AA==\",\"check\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}")));
                Reject(() => LaunchGate.Parse(Encoding.UTF8.GetBytes("{\"format\":1,\"iterations\":600000,\"salt\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"check\":\"AAAA\"}")));
                Reject(() => LaunchGate.Parse(Encoding.UTF8.GetBytes("{\"format\":1,\"iterations\":600000,\"salt\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"check\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"x\":1}")));
                Reject(() => LaunchGate.Parse(Encoding.UTF8.GetBytes("not json")));
            });
            Test("test-build-has-no-embedded-record-so-gui-fails-closed", () => Assert(LaunchGate.Load() == null, "Test build unexpectedly carries a launch password"));
            Test("lockout-grows-1-5-15-60-minutes-and-persists", () => {
                var now = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc);
                var g = LaunchGate.ReadGuard();
                Assert(g.Failures == 0 && LaunchGate.LockRemaining(g, now) == TimeSpan.Zero, "Fresh guard locked");
                int[] expected = { 1, 5, 15, 60, 60 };
                for (int round = 0; round < expected.Length; round++)
                {
                    for (int i = 0; i < LaunchGate.TriesPerLaunch - 1; i++) { LaunchGate.RecordFailure(g, now); Assert(LaunchGate.LockRemaining(g, now) == TimeSpan.Zero, "Locked too early"); }
                    LaunchGate.RecordFailure(g, now);
                    var reread = LaunchGate.ReadGuard();
                    Assert(Math.Abs((LaunchGate.LockRemaining(reread, now) - TimeSpan.FromMinutes(expected[round])).TotalSeconds) < 1, "Round " + round + " lock was " + LaunchGate.LockRemaining(reread, now));
                    now = reread.LockedUntilUtc.AddSeconds(1); g = reread;
                }
                LaunchGate.RecordSuccess(g);
                var cleared = LaunchGate.ReadGuard();
                Assert(cleared.Failures == 0 && LaunchGate.LockRemaining(cleared, now) == TimeSpan.Zero, "Success did not clear lockout");
            });
            Test("corrupt-guard-file-is-ignored-safely", () => {
                File.WriteAllText(Path.Combine(Config.StateDir, "launch-guard.json"), "{broken");
                var g = LaunchGate.ReadGuard();
                Assert(g.Failures == 0, "Corrupt guard misread");
            });
            Console.WriteLine("TOTAL " + count + " launch password cases passed");
            return 0;
        }
        catch (Exception e) { Console.WriteLine("FAIL " + e); return 1; }
    }
}
