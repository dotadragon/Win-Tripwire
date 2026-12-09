use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

const MAX_TRACKED_ACTORS: usize = 128;
const MAX_TIMESTAMPS_PER_ACTOR: usize = 16;
const RAPID_SWEEP_WINDOW_SECS: u64 = 30;
const SLOW_DRIP_SPAN_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatAssessment {
    pub risk_score: u8,
    pub severity: ThreatSeverity,
    pub matched_ttps: Vec<String>,
    pub recommended_action: String,
}

#[derive(Debug, Clone)]
pub struct HeuristicInput<'a> {
    pub exe_path: &'a str,
    pub category: &'a str,
    pub pid: u32,
    pub pid_reused: bool,
    pub ghost_open: bool,
    pub timestamp_unix: u64,
}

#[derive(Debug, Default, Clone)]
struct ActorWindow {
    categories: Vec<String>,
    timestamps: VecDeque<u64>,
    last_seen_unix: u64,
}

/// Bounded in-RAM sliding-window TTP scorer (< 64 KB) for detecting multi-stage infostealers.
#[derive(Debug, Default)]
pub struct HeuristicTracker {
    actors: HashMap<String, ActorWindow>,
    order: VecDeque<String>,
}

impl HeuristicTracker {
    pub fn assess(&mut self, input: HeuristicInput<'_>) -> ThreatAssessment {
        let mut score: u16 = 0;
        let mut ttps: Vec<String> = Vec::new();
        let norm_exe = input.exe_path.trim().to_ascii_lowercase();
        let file_name = norm_exe.rsplit('\\').next().unwrap_or(&norm_exe);

        // 1. Base signal by event category
        if input.category == "clipboard-hijack" {
            score += 45;
            ttps.push("clipboard_crypto_hijack".to_string());
        } else if input.category == "miner-trap" {
            score += 40;
            ttps.push("loopback_miner_stratum".to_string());
        } else {
            score += 20;
        }

        // 2. LOLBin & script host abuse
        if is_lolbin_exe(file_name) {
            score += 30;
            ttps.push("lolbin_script_abuse".to_string());
        }

        // 3. Suspicious execution path (%TEMP%, %APPDATA%, Downloads, Public)
        if is_suspicious_exec_path(&norm_exe) {
            score += 25;
            ttps.push("suspicious_execution_path".to_string());
        }

        // 4. COM / Surrogate anomaly (dllhost.exe / svchost.exe touching high-value decoys)
        if is_surrogate_exe(file_name) && is_high_value_decoy_category(input.category) {
            score += 35;
            ttps.push("com_surrogate_anomaly".to_string());
        }

        // 5. PID reuse / race indicator
        if input.pid_reused {
            score += 20;
            ttps.push("pid_reuse_race".to_string());
        }

        if input.ghost_open {
            score += 75;
            ttps.push("ghost_open_oplock_bypass".to_string());
        }

        // 6. Sliding-window behavioral TTPs (rapid multi-decoy sweep & slow-drip evasion)
        let actor_key = if !norm_exe.is_empty() {
            norm_exe.clone()
        } else {
            format!("pid:{}", input.pid)
        };
        self.evict_if_full(&actor_key);
        let entry = self.actors.entry(actor_key.clone()).or_default();
        if !self.order.iter().any(|k| k == &actor_key) {
            self.order.push_back(actor_key);
        }

        if !input.category.is_empty()
            && !entry.categories.iter().any(|c| c == input.category)
            && entry.categories.len() < 16
        {
            entry.categories.push(input.category.to_string());
        }
        if entry.timestamps.len() == MAX_TIMESTAMPS_PER_ACTOR {
            entry.timestamps.pop_front();
        }
        entry.timestamps.push_back(input.timestamp_unix);
        entry.last_seen_unix = input.timestamp_unix;

        let recent_count = entry
            .timestamps
            .iter()
            .filter(|&&ts| input.timestamp_unix.saturating_sub(ts) <= RAPID_SWEEP_WINDOW_SECS)
            .count();
        if entry.categories.len() >= 2 && recent_count >= 2 {
            score += 35;
            ttps.push("rapid_multi_decoy_sweep".to_string());
        }

        if let (Some(&oldest), Some(&newest)) = (entry.timestamps.front(), entry.timestamps.back()) {
            let span = newest.saturating_sub(oldest);
            if entry.timestamps.len() >= 3 && span >= SLOW_DRIP_SPAN_SECS {
                score += 30;
                ttps.push("slow_drip_evasion".to_string());
            }
        }

        let risk_score = score.min(100) as u8;
        let severity = match risk_score {
            80..=100 => ThreatSeverity::Critical,
            55..=79 => ThreatSeverity::High,
            30..=54 => ThreatSeverity::Medium,
            _ => ThreatSeverity::Low,
        };
        let recommended_action = match severity {
            ThreatSeverity::Critical => "high_confidence_stealer_alert".to_string(),
            ThreatSeverity::High => "likely_stealer_alert".to_string(),
            ThreatSeverity::Medium => "suspicious_review".to_string(),
            ThreatSeverity::Low => "log_notice".to_string(),
        };

        ThreatAssessment {
            risk_score,
            severity,
            matched_ttps: ttps,
            recommended_action,
        }
    }

    fn evict_if_full(&mut self, incoming_key: &str) {
        if self.actors.contains_key(incoming_key) {
            return;
        }
        while self.actors.len() >= MAX_TRACKED_ACTORS {
            if let Some(oldest_key) = self.order.pop_front() {
                self.actors.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

pub fn is_lolbin_exe(file_name_lower: &str) -> bool {
    matches!(
        file_name_lower,
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "mshta.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "certutil.exe"
            | "bitsadmin.exe"
            | "python.exe"
            | "pythonw.exe"
            | "node.exe"
    )
}

pub fn is_suspicious_exec_path(norm_exe_lower: &str) -> bool {
    norm_exe_lower.contains(r"\appdata\local\temp\")
        || norm_exe_lower.contains(r"\windows\temp\")
        || norm_exe_lower.contains(r"\appdata\roaming\")
        || norm_exe_lower.contains(r"\appdata\local\")
        || norm_exe_lower.contains(r"\downloads\")
        || norm_exe_lower.contains(r"\users\public\")
}

pub fn is_surrogate_exe(file_name_lower: &str) -> bool {
    matches!(file_name_lower, "dllhost.exe" | "svchost.exe")
}

pub fn is_high_value_decoy_category(category: &str) -> bool {
    category.starts_with("wallet-")
        || matches!(
            category,
            "env-secrets"
                | "ssh-key"
                | "cloud-creds"
                | "discord-token"
                | "steam-session"
                | "epic-session"
                | "social-passwords"
                | "telegram-session"
                | "roblox-cookie"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_rapid_multi_decoy_sweep_as_high_or_critical() {
        let mut tracker = HeuristicTracker::default();
        let a1 = tracker.assess(HeuristicInput {
            exe_path: r"C:\Users\alice\AppData\Local\Temp\stealer.exe",
            category: "browser-chrome",
            pid: 1200,
            pid_reused: false,
            ghost_open: false,
            timestamp_unix: 1000,
        });
        assert!(a1.risk_score >= 45);

        let a2 = tracker.assess(HeuristicInput {
            exe_path: r"C:\Users\alice\AppData\Local\Temp\stealer.exe",
            category: "wallet-exodus",
            pid: 1200,
            pid_reused: false,
            ghost_open: false,
            timestamp_unix: 1005,
        });
        assert!(a2.matched_ttps.iter().any(|t| t == "rapid_multi_decoy_sweep"));
        assert!(a2.matched_ttps.iter().any(|t| t == "suspicious_execution_path"));
        assert_eq!(a2.severity, ThreatSeverity::Critical);
    }

    #[test]
    fn scores_slow_drip_lolbin_com_surrogate_and_ghost_open() {
        let mut tracker = HeuristicTracker::default();
        for ts in [100, 140, 190] {
            let res = tracker.assess(HeuristicInput {
                exe_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                category: "ssh-key",
                pid: 4444,
                pid_reused: false,
                ghost_open: false,
                timestamp_unix: ts,
            });
            if ts == 190 {
                assert!(res.matched_ttps.iter().any(|t| t == "lolbin_script_abuse"));
                assert!(res.matched_ttps.iter().any(|t| t == "slow_drip_evasion"));
                assert!(res.severity >= ThreatSeverity::High);
            }
        }

        let com = tracker.assess(HeuristicInput {
            exe_path: r"C:\Windows\System32\dllhost.exe",
            category: "wallet-electrum",
            pid: 5555,
            pid_reused: false,
            ghost_open: false,
            timestamp_unix: 200,
        });
        assert!(com.matched_ttps.iter().any(|t| t == "com_surrogate_anomaly"));
        assert!(com.severity >= ThreatSeverity::High);

        let ghost = tracker.assess(HeuristicInput {
            exe_path: r"C:\Users\alice\Downloads\stealer.exe",
            category: "env-secrets",
            pid: 6666,
            pid_reused: false,
            ghost_open: true,
            timestamp_unix: 300,
        });
        assert!(ghost.matched_ttps.iter().any(|t| t == "ghost_open_oplock_bypass"));
        assert_eq!(ghost.severity, ThreatSeverity::Critical);
        assert!(ghost.risk_score >= 95);
    }
}
