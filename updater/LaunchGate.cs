using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace FarhinPatch
{
    // Farhin launch password: asked once every time the launcher opens, before it touches the network or any patch.
    // Only a salted PBKDF2-HMAC-SHA256 check (600,000 rounds) is embedded, never the password. Built without the
    // check, the program refuses to open (fails closed). Repeated wrong guesses lock the launcher for longer each
    // time (1, 5, 15, then 60 minutes), recorded in %APPDATA%\FarhinPatch\launch-guard.json.
    static class LaunchGate
    {
        internal const string ResourceName = "FarhinPatch.LaunchPassword";
        internal const int Iterations = 600000;
        internal const int TriesPerLaunch = 5;
        static readonly int[] LockMinutes = { 1, 5, 15, 60 };

        internal sealed class Check { public byte[] Salt, Hash; }

        internal static Check Load()
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName))
            {
                if (stream == null || stream.Length > 4096) return null;
                var bytes = new byte[stream.Length];
                int read = 0;
                while (read < bytes.Length) { int n = stream.Read(bytes, read, bytes.Length - read); if (n <= 0) return null; read += n; }
                return Parse(bytes);
            }
        }

        internal static Check Parse(byte[] bytes)
        {
            var d = StrictJson.Read(bytes, 4096);
            object format, iterations, salt, check;
            if (d == null || d.Count != 4 || !d.TryGetValue("format", out format) || !(format is int) || (int)format != 1 ||
                !d.TryGetValue("iterations", out iterations) || !(iterations is int) || (int)iterations != Iterations ||
                !d.TryGetValue("salt", out salt) || !(salt is string) || !d.TryGetValue("check", out check) || !(check is string))
                throw new InvalidDataException("Invalid launch password record.");
            var result = new Check { Salt = Convert.FromBase64String((string)salt), Hash = Convert.FromBase64String((string)check) };
            if (result.Salt.Length < 16 || result.Hash.Length != 32) throw new InvalidDataException("Invalid launch password record.");
            return result;
        }

        internal static bool Matches(Check check, string password)
        {
            if (check == null || string.IsNullOrEmpty(password) || password.Length > 1024) return false;
            byte[] actual;
            using (var kdf = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(password), check.Salt, Iterations, HashAlgorithmName.SHA256))
                actual = kdf.GetBytes(32);
            int diff = 0;
            for (int i = 0; i < 32; i++) diff |= actual[i] ^ check.Hash[i];
            return diff == 0;
        }

        // ---------------------------------------------------------------- persistent wrong-guess lockout
        internal sealed class Guard { public int Failures; public DateTime LockedUntilUtc; }

        static string GuardPath() { return Path.Combine(Config.StateDir, "launch-guard.json"); }

        internal static Guard ReadGuard()
        {
            var g = new Guard { LockedUntilUtc = DateTime.MinValue };
            try
            {
                var path = GuardPath();
                if (!File.Exists(path)) return g;
                Safety.NoLinks(path);
                if (new FileInfo(path).Length > 4096) return g;
                var d = StrictJson.Read(File.ReadAllBytes(path), 4096);
                object failures, until;
                if (d.TryGetValue("failures", out failures) && failures is int && (int)failures >= 0) g.Failures = Math.Min((int)failures, 1000000);
                if (d.TryGetValue("locked_until_utc", out until) && until is string)
                {
                    DateTime parsed;
                    if (DateTime.TryParseExact((string)until, "o", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsed))
                        g.LockedUntilUtc = parsed.ToUniversalTime();
                }
            }
            catch { }
            return g;
        }

        internal static void WriteGuard(Guard g)
        {
            try
            {
                Directory.CreateDirectory(Config.StateDir);
                var path = GuardPath();
                var temp = path + ".tmp";
                var text = "{\"failures\":" + g.Failures.ToString(CultureInfo.InvariantCulture) +
                           ",\"locked_until_utc\":\"" + g.LockedUntilUtc.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture) + "\"}";
                File.WriteAllText(temp, text, new UTF8Encoding(false));
                if (File.Exists(path)) File.Replace(temp, path, null); else File.Move(temp, path);
            }
            catch { }
        }

        internal static TimeSpan LockRemaining(Guard g, DateTime nowUtc)
        {
            return g.LockedUntilUtc > nowUtc ? g.LockedUntilUtc - nowUtc : TimeSpan.Zero;
        }

        internal static void RecordFailure(Guard g, DateTime nowUtc)
        {
            g.Failures++;
            if (g.Failures % TriesPerLaunch == 0)
            {
                int step = Math.Min(g.Failures / TriesPerLaunch, LockMinutes.Length) - 1;
                g.LockedUntilUtc = nowUtc.AddMinutes(LockMinutes[step]);
            }
            WriteGuard(g);
        }

        internal static void RecordSuccess(Guard g) { g.Failures = 0; g.LockedUntilUtc = DateTime.MinValue; WriteGuard(g); }

        // ---------------------------------------------------------------- GUI
        /// <summary>True when the right password was entered. Closing, cancelling or running out of tries returns false.</summary>
        internal static bool Unlock(IWin32Window owner)
        {
            Check check;
            try { check = Load(); } catch { check = null; }
            if (check == null)
            {
                MessageBox.Show(owner, "This copy of the Farhin Launcher has no launch password built in, so it will not open.",
                                "Farhin Launcher", MessageBoxButtons.OK, MessageBoxIcon.Stop);
                return false;
            }
            var guard = ReadGuard();
            string message = "Enter the Farhin password:";
            for (int attempt = 0; attempt < TriesPerLaunch; attempt++)
            {
                var wait = LockRemaining(guard, DateTime.UtcNow);
                if (wait > TimeSpan.Zero)
                {
                    MessageBox.Show(owner, "Too many wrong passwords. Try again in " + Math.Max(1, (int)Math.Ceiling(wait.TotalMinutes)) + " minute(s).",
                                    "Farhin Launcher", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return false;
                }
                var entered = Prompt(owner, message);
                if (entered == null) return false;
                if (Matches(check, entered)) { RecordSuccess(guard); return true; }
                RecordFailure(guard, DateTime.UtcNow);
                message = "That password is wrong. Try again:";
            }
            return false;
        }

        static string Prompt(IWin32Window owner, string message)
        {
            using (var form = PatchDialogs.Window("Farhin password", 170))
            {
                form.ClientSize = new Size(470, 170);
                var title = new Label { Text = message, Location = new Point(20, 18), Size = new Size(425, 24) };
                var box = new TextBox { UseSystemPasswordChar = true, Location = new Point(20, 56), Size = new Size(425, 26), MaxLength = 1024 };
                var ok = new Button { Text = "Unlock", DialogResult = DialogResult.OK, Location = new Point(250, 108), Size = new Size(95, 32) };
                var cancel = new Button { Text = "Close", DialogResult = DialogResult.Cancel, Location = new Point(350, 108), Size = new Size(95, 32) };
                form.Controls.AddRange(new Control[] { title, box, ok, cancel });
                form.AcceptButton = ok; form.CancelButton = cancel;
                form.Shown += delegate { box.Focus(); };
                return form.ShowDialog(owner) == DialogResult.OK ? box.Text : null;
            }
        }
    }
}
