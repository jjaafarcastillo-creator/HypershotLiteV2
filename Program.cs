using System;
using System.Windows.Forms;

namespace HypershotLite
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.SetHighDpiMode(
                HighDpiMode.PerMonitorV2);

            Application.EnableVisualStyles();

            Application.SetCompatibleTextRenderingDefault(false);

            ApplicationConfiguration.Initialize();

            Application.Run(new MainForm());
        }
    }
}
