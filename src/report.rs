use serde::Serialize;
use crate::findings::Finding;
use crate::score::Score;

#[derive(Serialize)]
pub struct SkillReport {
    pub skill: String,
    pub score: Score,
    pub findings: Vec<Finding>,
    pub has_executable_scripts: bool,
}

pub fn to_json(reports: &[SkillReport]) -> String {
    serde_json::to_string_pretty(reports).expect("serialize reports")
}

/// Neutralise terminal control and bidi-override chars in text taken from the scanned
/// skill (file names, frontmatter name), so a hostile skill cannot rewrite or hide the
/// report with ANSI escapes or reordered text.
pub fn term_safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

pub fn print_terminal(reports: &[SkillReport]) {
    for r in reports {
        println!("{}  [{:?} {}]{}", term_safe(&r.skill), r.score.band, r.score.value,
            if r.has_executable_scripts { "  (ships scripts)" } else { "" });
        for f in &r.findings {
            let line = f.line.map(|l| l.to_string()).unwrap_or_else(|| "-".into());
            // Pad the stringified label — `{:<8?}` does not pad derived Debug output,
            // so long labels (Critical/Medium) misalign the columns.
            let sev = format!("{:?}", f.severity);
            println!("  {sev:<8} {:<18} {}:{}  {}", f.category, term_safe(&f.file), line, term_safe(&f.description));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::{Band, Score};
    #[test]
    fn json_contains_skill_and_band() {
        let r = SkillReport {
            skill: "demo".into(),
            score: Score { value: 65, band: Band::High, exit_code: 1 },
            findings: vec![], has_executable_scripts: true,
        };
        let out = to_json(&[r]);
        assert!(out.contains("\"skill\": \"demo\""));
        assert!(out.contains("\"HIGH\""));
    }
    #[test]
    fn term_safe_escapes_ansi_and_bidi() {
        let out = term_safe("evil\x1b[2Jname\u{202E}txt.sh");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\u{202E}'));
        assert_eq!(out, "evil\\u{1b}[2Jname\\u{202e}txt.sh");
        assert_eq!(term_safe("SKILL.md"), "SKILL.md");
    }
}
