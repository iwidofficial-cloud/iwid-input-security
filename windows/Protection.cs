// SPDX-License-Identifier: MIT
using System;
using System.Diagnostics;
using System.IO;
using System.Management;

namespace IWID.KeyGuard
{
    internal enum Health { Unknown, Off, Old, Threat, Ready }

    internal static class Defender
    {
        private const string Scope = @"\\.\root\Microsoft\Windows\Defender";

        internal static Health Evaluate(bool active, bool current, bool threat)
        {
            if (threat) return Health.Threat;
            if (!active) return Health.Off;
            return current ? Health.Ready : Health.Old;
        }

        internal static bool Fresh(Health status, long sample, long now)
        {
            return status == Health.Ready && sample >= 0 && sample <= now && now - sample < 15000;
        }

        // Fail closed for missing, disabled, stale or inaccessible providers.
        // Do not query paths, samples, process names or keyboard data.
        internal static Health Read()
        {
            try
            {
                bool active = false, current = false, threat = false;
                int reports = 0;
                using (var search = new ManagementObjectSearcher(Scope,
                    "SELECT AMServiceEnabled,AntivirusEnabled,AMRunningMode,RealTimeProtectionEnabled," +
                    "BehaviorMonitorEnabled,OnAccessProtectionEnabled,DefenderSignaturesOutOfDate," +
                    "AntivirusSignatureAge FROM MSFT_MpComputerStatus"))
                using (var rows = search.Get())
                {
                    foreach (ManagementObject row in rows)
                    using (row)
                    {
                        reports++;
                        active = Equals(row["AMRunningMode"], "Normal") &&
                                 Equals(row["AMServiceEnabled"], true) &&
                                 Equals(row["AntivirusEnabled"], true) &&
                                 Equals(row["RealTimeProtectionEnabled"], true) &&
                                 Equals(row["BehaviorMonitorEnabled"], true) &&
                                 Equals(row["OnAccessProtectionEnabled"], true);
                        current = Equals(row["DefenderSignaturesOutOfDate"], false) &&
                                  row["AntivirusSignatureAge"] != null &&
                                  Convert.ToUInt64(row["AntivirusSignatureAge"]) <= 2;
                    }
                }
                if (reports != 1) return Health.Unknown;
                using (var search = new ManagementObjectSearcher(Scope, "SELECT IsActive FROM MSFT_MpThreat"))
                using (var rows = search.Get())
                {
                    foreach (ManagementObject row in rows)
                    using (row)
                    {
                        if (!(row["IsActive"] is bool)) return Health.Unknown;
                        threat |= (bool)row["IsActive"];
                    }
                }
                return Evaluate(active, current, threat);
            }
            catch (Exception) { return Health.Unknown; }
        }

        internal static string Describe(Health state)
        {
            switch (state)
            {
                case Health.Ready: return "실시간 보호와 동작 감시가 켜져 있습니다.";
                case Health.Off: return "Defender 실시간 보호와 동작 감시를 확인하세요.";
                case Health.Threat: return "활성 위협이 있습니다. Windows 보안을 확인하세요.";
                case Health.Old: return "Defender 보안 인텔리전트를 업데이트하세요.";
                default: return "Defender 상태를 확인할 수 없습니다.";
            }
        }

        // Only used after the user explicitly requests a scan. No user arguments.
        internal static int Scan(bool full)
        {
            string directory = Path.Combine(Environment.GetFolderPath(
                Environment.SpecialFolder.ProgramFiles), "Windows Defender");
            string exe = Path.Combine(directory, "MpCmdRun.exe");
            if (!File.Exists(exe)) return -1;
            using (var process = Process.Start(new ProcessStartInfo {
                FileName = exe, Arguments = full ? "-Scan -ScanType 2" : "-Scan -ScanType 1",
                WorkingDirectory = directory, UseShellExecute = true, Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            }))
            {
                process.WaitForExit();
                return process.ExitCode;
            }
        }
    }
}
