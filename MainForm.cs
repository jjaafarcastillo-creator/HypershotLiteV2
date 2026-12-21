using System;
using System.Drawing;
using System.Windows.Forms;

namespace HypershotLite
{
    public sealed class MainForm : Form
    {
        private readonly Label statusLabel;
        private readonly Label processLabel;
        private readonly TextBox diagnosticBox;
        private readonly Button loadButton;

        private RobloxMemory memory;
        private GameReader reader;

        public MainForm()
        {
            Text = "HypershotLite V2 - Game Reader";

            Width = 670;
            Height = 460;

            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;

            BackColor = Color.FromArgb(18, 20, 27);
            ForeColor = Color.White;

            Font = new Font("Segoe UI", 10F);

            var title = new Label
            {
                Text = "HYPERSHOT LITE V2",
                Font = new Font("Segoe UI Semibold", 23F),
                ForeColor = Color.FromArgb(110, 255, 165),
                AutoSize = true,
                Left = 32,
                Top = 24
            };

            var subtitle = new Label
            {
                Text = "External game reader - profile diagnostic",
                ForeColor = Color.Silver,
                AutoSize = true,
                Left = 36,
                Top = 78
            };

            statusLabel = new Label
            {
                Text = "Join Hypershot, then click LOAD READER.",
                Font = new Font("Segoe UI Semibold", 12F),
                AutoSize = true,
                Left = 36,
                Top = 122
            };

            processLabel = new Label
            {
                Text = "No memory writes. No DLL injection.",
                ForeColor = Color.LightGray,
                AutoSize = true,
                Left = 37,
                Top = 157
            };

            loadButton = new Button
            {
                Text = "LOAD READER",
                Left = 36,
                Top = 198,
                Width = 570,
                Height = 42,
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(42, 153, 94),
                ForeColor = Color.White
            };

            loadButton.FlatAppearance.BorderSize = 0;
            loadButton.Click += LoadButtonClick;

            diagnosticBox = new TextBox
            {
                Left = 36,
                Top = 261,
                Width = 570,
                Height = 115,
                Multiline = true,
                ReadOnly = true,
                BackColor = Color.FromArgb(8, 10, 15),
                ForeColor = Color.LightGray,
                BorderStyle = BorderStyle.FixedSingle,
                ScrollBars = ScrollBars.Vertical,
                Text =
                    "Waiting...\r\n" +
                    "Open normal Roblox Player and enter " +
                    "a Hypershot match first."
            };

            Controls.Add(title);
            Controls.Add(subtitle);
            Controls.Add(statusLabel);
            Controls.Add(processLabel);
            Controls.Add(loadButton);
            Controls.Add(diagnosticBox);

            FormClosing += MainFormClosing;
        }

        private void MainFormClosing(
            object sender,
            FormClosingEventArgs e)
        {
            Cleanup();
        }

        private void LoadButtonClick(
            object sender,
            EventArgs e)
        {
            loadButton.Enabled = false;

            try
            {
                Cleanup();

                memory = new RobloxMemory();

                if (!memory.Open())
                {
                    statusLabel.Text =
                        "Could not open Roblox";

                    statusLabel.ForeColor =
                        Color.FromArgb(255, 190, 100);

                    diagnosticBox.Text = memory.LastError;
                    return;
                }

                processLabel.Text =
                    "Roblox process ID: " +
                    memory.Process.Id +
                    " | Version: " +
                    memory.Version;

                reader = new GameReader(memory);

                if (!reader.Attach())
                {
                    statusLabel.Text =
                        "Game reader needs an offset update";

                    statusLabel.ForeColor =
                        Color.FromArgb(255, 190, 100);

                    diagnosticBox.Text = reader.Error;
                    return;
                }

                statusLabel.Text =
                    "Game reader connected";

                statusLabel.ForeColor =
                    Color.FromArgb(110, 255, 165);

                diagnosticBox.Text =
                    reader.DiagnosticSummary();
            }
            catch (Exception error)
            {
                statusLabel.Text = "Reader error";

                statusLabel.ForeColor =
                    Color.FromArgb(255, 130, 130);

                diagnosticBox.Text =
                    error.GetType().Name +
                    "\r\n" +
                    error.Message;
            }
            finally
            {
                loadButton.Enabled = true;
            }
        }

        private void Cleanup()
        {
            if (memory != null)
            {
                memory.Close();
            }

            memory = null;
            reader = null;
        }
    }
}
