// Farhin launch password in the actual launcher window. Compile with all root sources, the media resources and a
// TEST-ONLY record embedded as FarhinPatch.LaunchPassword (/main:LaunchGateGuiTests). Args: scratch folder, the
// test record's password, optional PNG path for a picture of the prompt.
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using FarhinPatch;

static class LaunchGateGuiTests
{
    static void Assert(bool ok, string why) { if (!ok) throw new Exception(why); }
    static void Pump(Func<bool> ready, int seconds = 60)
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (!ready()) { if (DateTime.UtcNow > end) throw new Exception("Timed out; forms=" + string.Join(",", Application.OpenForms.Cast<Form>().Select(f => f.Text))); Application.DoEvents(); Thread.Sleep(10); }
        Application.DoEvents();
    }

    // Runs one launch: answers each prompt from the queue ("" = press Close). Returns prompt texts and whether the window survived.
    static Tuple<string[], bool> Launch(string fixture, string[] answers, string png)
    {
        var shown = new System.Collections.Generic.List<string>();
        int next = 0;
        var watch = new System.Windows.Forms.Timer { Interval = 100 };
        watch.Tick += delegate {
            foreach (Form o in Application.OpenForms.Cast<Form>().ToArray())
            {
                if (!o.Text.StartsWith("Farhin password") || o.Tag as string == "answered") continue;
                o.Tag = "answered";
                shown.Add(string.Join(" / ", o.Controls.OfType<Label>().Select(l => l.Text)));
                if (png != null && shown.Count == 1) using (var b = new Bitmap(o.Width, o.Height)) { o.DrawToBitmap(b, new Rectangle(Point.Empty, b.Size)); b.Save(png); }
                var answer = next < answers.Length ? answers[next++] : "";
                if (answer == "") { o.Controls.OfType<Button>().First(b => b.Text == "Close").PerformClick(); continue; }
                o.Controls.OfType<TextBox>().First().Text = answer;
                o.Controls.OfType<Button>().First(b => b.Text == "Unlock").PerformClick();
            }
        };
        watch.Start();
        bool closed = false;
        var form = new MainForm(new FolderSource(fixture), null, true) { Opacity = 0, ShowInTaskbar = false, StartPosition = FormStartPosition.Manual, Location = new Point(-32000, -32000) };
        form.FormClosed += delegate { closed = true; };
        form.Show();
        Pump(() => closed || (next >= answers.Length && shown.Count >= answers.Length && !Application.OpenForms.Cast<Form>().Any(f => f.Text.StartsWith("Farhin password"))));
        Pump(() => true);
        bool alive = !closed && !form.IsDisposed;
        watch.Stop(); watch.Dispose();
        if (!form.IsDisposed) form.Close();
        return Tuple.Create(shown.ToArray(), alive);
    }

    [STAThread]
    static int Main(string[] args)
    {
        try
        {
            var root = Path.GetFullPath(args[0]); var password = args[1]; string png = args.Length > 2 ? args[2] : null;
            var fixture = Path.Combine(root, "source"); Directory.CreateDirectory(fixture);
            Config.StateDir = Path.Combine(root, "state"); Directory.CreateDirectory(Config.StateDir);
            Config.StartAmbienceMuted = true;
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            MainForm.RequireLaunchPassword = true;
            Assert(LaunchGate.Load() != null, "Test build is missing its test launch record");

            var r = Launch(fixture, new[] { password }, png);
            Assert(r.Item1.Length == 1 && r.Item1[0].Contains("Enter the Farhin password") && r.Item2, "Right password: " + string.Join(" | ", r.Item1) + " alive=" + r.Item2);
            Console.WriteLine("PASS the launcher asks once on open and stays open after the right password");

            r = Launch(fixture, new[] { "wrong one", password }, null);
            Assert(r.Item1.Length == 2 && r.Item1[1].Contains("That password is wrong") && r.Item2, "Wrong then right: " + string.Join(" | ", r.Item1));
            Assert(LaunchGate.ReadGuard().Failures == 0, "Success did not clear the wrong-guess count");
            Console.WriteLine("PASS a wrong password is refused, then the right one opens the launcher");

            r = Launch(fixture, new[] { "" }, null);
            Assert(r.Item1.Length == 1 && !r.Item2, "Closing the prompt must close the launcher");
            Console.WriteLine("PASS closing the password prompt closes the launcher");

            r = Launch(fixture, new[] { "a", "b", "c", "d", "e" }, null);
            Assert(r.Item1.Length == 5 && !r.Item2, "Five wrong tries must close the launcher; prompts=" + r.Item1.Length);
            var g = LaunchGate.ReadGuard();
            Assert(g.Failures == 5 && LaunchGate.LockRemaining(g, DateTime.UtcNow) > TimeSpan.FromSeconds(50), "Lockout not recorded");
            Console.WriteLine("PASS five wrong tries close the launcher and lock it for a minute");

            Console.WriteLine("TOTAL 4 launch password GUI scenarios passed");
            return 0;
        }
        catch (Exception e) { Console.WriteLine("FAIL " + e); return 1; }
    }
}
