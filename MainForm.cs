using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace HypershotLite
{
    public sealed class MainForm : Form
    {
        private readonly Label statusLabel;
        private readonly Label processLabel;
        private readonly TextBox diagnosticBox;
        private readonly Button loadButton;
        private readonly Button scanButton;

        private RobloxMemory memory;
        private GameReader reader;

        public MainForm()
        {
            Text = "HypershotLite V2 - Client Diagnostics";

            Width = 680;
            Height = 525;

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
                Top = 22
            };

            var subtitle = new Label
            {
                Text = "External client diagnostics",
                ForeColor = Color.Silver,
                AutoSize = true,
                Left = 36,
                Top = 75
            };

            statusLabel = new Label
            {
                Text = "Join Hypershot before diagnosing.",
                Font = new Font("Segoe UI Semibold", 12F),
                AutoSize = true,
                Left = 36,
                Top = 116
            };

            processLabel = new Label
            {
                Text = "Read-only. No injection or memory writes.",
                ForeColor = Color.LightGray,
                AutoSize = true,
                Left = 37,
                Top = 150
            };

            loadButton = new Button
            {
                Text = "LOAD READER",
                Left = 36,
                Top = 189,
                Width = 280,
                Height = 40,
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(42, 153, 94),
                ForeColor = Color.White
            };

            loadButton.FlatAppearance.BorderSize = 0;
            loadButton.Click += LoadButtonClick;

            scanButton = new Button
            {
                Text = "SCAN CLIENT",
                Left = 329,
                Top = 189,
                Width = 280,
                Height = 40,
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(52, 82, 140),
                ForeColor = Color.White
            };

            scanButton.FlatAppearance.BorderSize = 0;
            scanButton.Click += ScanButtonClick;

            diagnosticBox = new TextBox
            {
                Left = 36,
                Top = 250,
                Width = 573,
                Height = 195,
                Multiline = true,
                ReadOnly = true,
                BackColor = Color.FromArgb(8, 10, 15),
                ForeColor = Color.LightGray,
                BorderStyle = BorderStyle.FixedSingle,
                ScrollBars = ScrollBars.Vertical,
                Text =
                    "First click LOAD READER.\r\n" +
                    "If offsets do not match, click SCAN CLIENT.\r\n" +
                    "The report will be saved beside HypershotLite.exe."
            };

            Controls.Add(title);
            Controls.Add(subtitle);
            Controls.Add(statusLabel);
            Controls.Add(processLabel);
            Controls.Add(loadButton);
            Controls.Add(scanButton);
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
            scanButton.Enabled = false;

            try
            {
                if (memory == null)
                {
                    memory = new RobloxMemory();
                }

                if (memory.Process == null)
                {
                    if (!memory.Open())
                    {
                        statusLabel.Text = "Could not open Roblox";
                        statusLabel.ForeColor =
                            Color.FromArgb(255, 190, 100);

                        diagnosticBox.Text = memory.LastError;
                        return;
                    }
                }

                processLabel.Text =
                    "Roblox process ID: " + memory.Process.Id +
                    " | Version: " + memory.Version;

                reader = new GameReader(memory);

                if (!reader.Attach())
                {
                    statusLabel.Text =
                        "Reader attached, but offsets need updating";

                    statusLabel.ForeColor =
                        Color.FromArgb(255, 190, 100);

                    diagnosticBox.Text =
                        reader.Error +
                        "\r\n\r\n" +
                        "Now click SCAN CLIENT.\r\n" +
                        "It can take several seconds. " +
                        "Do not close Roblox during the scan.";

                    return;
                }

                statusLabel.Text = "Game reader connected";

                statusLabel.ForeColor =
                    Color.FromArgb(110, 255, 165);

                diagnosticBox.Text = reader.DiagnosticSummary();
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
                scanButton.Enabled = true;
            }
        }

        private void ScanButtonClick(
            object sender,
            EventArgs e)
        {
            loadButton.Enabled = false;
            scanButton.Enabled = false;

            try
            {
                statusLabel.Text = "Scanning... please wait";

                statusLabel.ForeColor =
                    Color.FromArgb(110, 220, 255);

                diagnosticBox.Text =
                    "Scanning readable client memory for diagnostics.\r\n" +
                    "This window may pause for several seconds.";

                diagnosticBox.Refresh();
                statusLabel.Refresh();
                Application.DoEvents();

                if (memory == null || memory.Process == null)
                {
                    memory?.Close();
                    memory = new RobloxMemory();

                    if (!memory.Open())
                    {
                        diagnosticBox.Text = memory.LastError;
                        return;
                    }
                }

                string report = ClientScanner.ScanForDiagnostics(memory);

                string reportPath = Path.Combine(
                    Application.StartupPath,
                    "HypershotLite-diagnostic.txt");

                File.WriteAllText(reportPath, report);

                statusLabel.Text = "Scan complete";

                statusLabel.ForeColor =
                    Color.FromArgb(110, 255, 165);

                diagnosticBox.Text =
                    "Report saved:\r\n" +
                    reportPath +
                    "\r\n\r\n" +
                    "Open that text file, select all, copy, " +
                    "and paste it here.\r\n\r\n" +
                    report;
            }
            catch (Exception error)
            {
                statusLabel.Text = "Scanner error";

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
                scanButton.Enabled = true;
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
