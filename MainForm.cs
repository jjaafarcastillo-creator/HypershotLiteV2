using System;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace HypershotLite
{
    public sealed class MainForm : Form
    {
        private readonly Label statusLabel;
        private readonly Label processLabel;
        private readonly Button checkButton;

        private const uint ProcessVmRead = 0x0010;
        private const uint ProcessQueryInformation = 0x0400;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(
            uint desiredAccess,
            bool inheritHandle,
            int processId);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);

        public MainForm()
        {
            Text = "HypershotLite V2";
            Width = 560;
            Height = 360;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            BackColor = Color.FromArgb(18, 20, 27);
            ForeColor = Color.White;
            Font = new Font("Segoe UI", 11F);

            var title = new Label
            {
                Text = "HYPERSHOT LITE V2",
                Font = new Font("Segoe UI Semibold", 23F),
                ForeColor = Color.FromArgb(110, 255, 165),
                AutoSize = true,
                Left = 34,
                Top = 26
            };

            var subtitle = new Label
            {
                Text = "Clean bootstrap - external Windows build",
                ForeColor = Color.Silver,
                AutoSize = true,
                Left = 38,
                Top = 82
            };

            statusLabel = new Label
            {
                Text = "Ready",
                Font = new Font("Segoe UI Semibold", 14F),
                AutoSize = true,
                Left = 38,
                Top = 137
            };

            processLabel = new Label
            {
                Text = "This build checks Roblox read access.",
                ForeColor = Color.LightGray,
                AutoSize = true,
                Left = 39,
                Top = 176
            };

            checkButton = new Button
            {
                Text = "CHECK ROBLOX",
                Left = 38,
                Top = 225,
                Width = 465,
                Height = 43,
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(42, 153, 94),
                ForeColor = Color.White
            };

            checkButton.FlatAppearance.BorderSize = 0;
            checkButton.Click += CheckButtonClick;

            var note = new Label
            {
                Text = "Aim and ESP are added after this bootstrap is verified.",
                ForeColor = Color.Silver,
                AutoSize = true,
                Left = 39,
                Top = 283
            };

            Controls.Add(title);
            Controls.Add(subtitle);
            Controls.Add(statusLabel);
            Controls.Add(processLabel);
            Controls.Add(checkButton);
            Controls.Add(note);

            Shown += (_, _) => CheckRoblox();
        }

        private void CheckButtonClick(object sender, EventArgs e)
        {
            CheckRoblox();
        }

        private void CheckRoblox()
        {
            checkButton.Enabled = false;

            try
            {
                Process roblox = Process
                    .GetProcessesByName("RobloxPlayerBeta")
                    .FirstOrDefault();

                if (roblox == null)
                {
                    statusLabel.Text = "Open normal Roblox Player";
                    statusLabel.ForeColor =
                        Color.FromArgb(255, 195, 105);

                    processLabel.Text =
                        "RobloxPlayerBeta.exe was not found.";

                    return;
                }

                using (roblox)
                {
                    processLabel.Text =
                        "Roblox found - process ID: " + roblox.Id;

                    IntPtr handle = OpenProcess(
                        ProcessVmRead | ProcessQueryInformation,
                        false,
                        roblox.Id);

                    if (handle == IntPtr.Zero)
                    {
                        statusLabel.Text = "Read access denied";
                        statusLabel.ForeColor =
                            Color.FromArgb(255, 195, 105);

                        processLabel.Text =
                            "Run HypershotLite as administrator.";

                        return;
                    }

                    CloseHandle(handle);

                    statusLabel.Text = "Bootstrap connected";
                    statusLabel.ForeColor =
                        Color.FromArgb(110, 255, 165);

                    processLabel.Text =
                        "Roblox read access works. Bootstrap successful.";
                }
            }
            catch (Exception error)
            {
                statusLabel.Text = "Check failed";
                statusLabel.ForeColor =
                    Color.FromArgb(255, 130, 130);

                processLabel.Text = error.Message;
            }
            finally
            {
                checkButton.Enabled = true;
            }
        }
    }
}
