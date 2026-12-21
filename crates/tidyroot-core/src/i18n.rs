use serde::{Deserialize, Serialize};

/// UI language supported by Tidyroot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Ru,
    Et,
}

impl Lang {
    /// Parses a locale code such as `ru`, `ru-EE` or `ru_RU` (case-insensitive).
    pub fn from_code(code: &str) -> Option<Lang> {
        let primary = code.split(['-', '_']).next()?.to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Lang::En),
            "ru" => Some(Lang::Ru),
            "et" => Some(Lang::Et),
            _ => None,
        }
    }
}

/// A user-facing text in up to three languages; `en` is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Localized {
    pub en: String,
    #[serde(default)]
    pub ru: Option<String>,
    #[serde(default)]
    pub et: Option<String>,
}

impl Localized {
    pub fn en(s: impl Into<String>) -> Self {
        Localized {
            en: s.into(),
            ru: None,
            et: None,
        }
    }

    /// Returns the text in `lang`, falling back to English when missing.
    pub fn get(&self, lang: Lang) -> &str {
        let text = match lang {
            Lang::En => None,
            Lang::Ru => self.ru.as_deref(),
            Lang::Et => self.et.as_deref(),
        };
        text.unwrap_or(&self.en)
    }
}

/// Parses `defaults read -g AppleLanguages` output; the first supported language wins, else English.
pub fn lang_from_apple_languages(output: &str) -> Lang {
    output
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|t| !t.is_empty())
        .find_map(Lang::from_code)
        .unwrap_or(Lang::En)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_to_en() {
        let l = Localized {
            en: "Cache".into(),
            ru: None,
            et: None,
        };
        assert_eq!(l.get(Lang::Et), "Cache");
    }

    #[test]
    fn picks_language() {
        let l = Localized {
            en: "a".into(),
            ru: Some("б".into()),
            et: Some("c".into()),
        };
        assert_eq!(l.get(Lang::Ru), "б");
    }

    #[test]
    fn apple_languages_first_supported() {
        assert_eq!(
            lang_from_apple_languages("(\n    \"en-US\",\n    \"ru-EE\",\n    \"et-EE\"\n)"),
            Lang::En
        );
        assert_eq!(
            lang_from_apple_languages("(\n    \"de-DE\",\n    \"et-EE\"\n)"),
            Lang::Et
        );
        assert_eq!(lang_from_apple_languages("garbage"), Lang::En);
    }

    #[test]
    fn parses_localized_toml() {
        let l: Localized = toml::from_str("en = \"x\"\nru = \"й\"").unwrap();
        assert_eq!(l.get(Lang::Ru), "й");
    }

    #[test]
    fn from_code_variants() {
        assert_eq!(Lang::from_code("ru"), Some(Lang::Ru));
        assert_eq!(Lang::from_code("ru-EE"), Some(Lang::Ru));
        assert_eq!(Lang::from_code("ru_RU"), Some(Lang::Ru));
        assert_eq!(Lang::from_code("de"), None);
    }
}
