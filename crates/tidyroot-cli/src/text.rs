//! CLI-only strings in en/ru/et. Rule titles and block reasons come from the core.

use tidyroot_core::i18n::Lang;
use tidyroot_core::rules::Category;

pub struct Text {
    pub default_selection: &'static str,
    pub notices: &'static str,
    pub nothing_found: &'static str,
    pub unknown_ids: &'static str,
    pub blocked_excluded: &'static str,
    pub nothing_selected: &'static str,
    pub will_clean: &'static str,
    pub commands_header: &'static str,
    pub review_header: &'static str,
    pub total: &'static str,
    pub permanent_note: &'static str,
    pub prompt_delete: &'static str,
    pub prompt_purge: &'static str,
    pub nothing_deleted: &'static str,
    pub freed: &'static str,
    pub in_trash: &'static str,
    pub skipped: &'static str,
    pub failed: &'static str,
    pub nothing_to_purge: &'static str,
    pub will_purge: &'static str,
    pub items: &'static str,
    pub purged: &'static str,
    pub purge_skipped: &'static str,
    pub unusable_home: &'static str,
    /// Words accepted as "yes" besides `y`/`yes`.
    pub yes_words: &'static [&'static str],
}

const EN: Text = Text {
    default_selection: "Default selection",
    notices: "Notices",
    nothing_found: "Nothing to clean up was found.",
    unknown_ids: "Unknown ids",
    blocked_excluded: "Blocked, excluded",
    nothing_selected: "Nothing to clean: no unblocked items selected.",
    will_clean: "Will be cleaned",
    commands_header: "Commands that will be run",
    review_header: "Review these first (not freely recreatable)",
    total: "Total",
    permanent_note: "Permanent deletion: items will NOT go to the Trash.",
    prompt_delete: "Delete? [y/N] ",
    prompt_purge: "Delete permanently? [y/N] ",
    nothing_deleted: "Nothing deleted.",
    freed: "Freed",
    in_trash: "Moved to Trash",
    skipped: "Skipped",
    failed: "Failed",
    nothing_to_purge: "Nothing to delete permanently.",
    will_purge: "Will be deleted permanently from the Trash",
    items: "items",
    purged: "Permanently deleted",
    purge_skipped: "Not removed (not in Trash any more or not the item Tidyroot moved)",
    unusable_home: "HOME is not set or is not an absolute path to an existing folder; Tidyroot will not start.",
    yes_words: &[],
};

const RU: Text = Text {
    default_selection: "Выбрано по умолчанию",
    notices: "Заметки",
    nothing_found: "Ничего для очистки не найдено.",
    unknown_ids: "Неизвестные id",
    blocked_excluded: "Заблокировано, исключено",
    nothing_selected: "Нечего очищать: нет выбранных незаблокированных элементов.",
    will_clean: "Будет очищено",
    commands_header: "Будут выполнены команды",
    review_header: "Проверьте сначала (нельзя просто воссоздать)",
    total: "Итого",
    permanent_note: "Удаление навсегда: элементы НЕ попадут в Корзину.",
    prompt_delete: "Удалить? [y/N] ",
    prompt_purge: "Удалить навсегда? [y/N] ",
    nothing_deleted: "Ничего не удалено.",
    freed: "Освобождено",
    in_trash: "Перемещено в Корзину",
    skipped: "Пропущено",
    failed: "Ошибки",
    nothing_to_purge: "Нечего удалять навсегда.",
    will_purge: "Будет удалено навсегда из Корзины",
    items: "элементов",
    purged: "Удалено навсегда",
    purge_skipped: "Не удалено (больше не в Корзине или не тот элемент, который переместил Tidyroot)",
    unusable_home: "Переменная HOME не задана или не является абсолютным путём к существующей папке; Tidyroot не запущен.",
    yes_words: &["д", "да"],
};

const ET: Text = Text {
    default_selection: "Vaikimisi valik",
    notices: "Märkused",
    nothing_found: "Puhastatavat ei leitud.",
    unknown_ids: "Tundmatud id-d",
    blocked_excluded: "Blokeeritud, välja jäetud",
    nothing_selected: "Pole midagi puhastada: valitud blokeerimata üksusi pole.",
    will_clean: "Puhastatakse",
    commands_header: "Käivitatakse käsud",
    review_header: "Vaadake esmalt üle (pole lihtsalt taastatav)",
    total: "Kokku",
    permanent_note: "Jäädav kustutamine: üksused EI lähe prügikasti.",
    prompt_delete: "Kustutada? [y/N] ",
    prompt_purge: "Kustutada jäädavalt? [y/N] ",
    nothing_deleted: "Midagi ei kustutatud.",
    freed: "Vabastatud",
    in_trash: "Prügikasti tõstetud",
    skipped: "Vahele jäetud",
    failed: "Ebaõnnestus",
    nothing_to_purge: "Pole midagi jäädavalt kustutada.",
    will_purge: "Kustutatakse prügikastist jäädavalt",
    items: "üksust",
    purged: "Jäädavalt kustutatud",
    purge_skipped: "Ei eemaldatud (pole enam prügikastis või pole see üksus, mille Tidyroot tõstis)",
    unusable_home: "HOME pole määratud või pole absoluutne tee olemasolevasse kausta; Tidyroot ei käivitu.",
    yes_words: &["j", "jah"],
};

pub fn text(lang: Lang) -> &'static Text {
    match lang {
        Lang::En => &EN,
        Lang::Ru => &RU,
        Lang::Et => &ET,
    }
}

pub fn category_name(c: Category, lang: Lang) -> &'static str {
    use Category::*;
    match (c, lang) {
        (Projects, Lang::En) => "Projects",
        (Projects, Lang::Ru) => "Проекты",
        (Projects, Lang::Et) => "Projektid",
        (ToolCaches, Lang::En) => "Tool caches",
        (ToolCaches, Lang::Ru) => "Кэши инструментов",
        (ToolCaches, Lang::Et) => "Tööriistade vahemälud",
        (IdeEditors, Lang::En) => "IDEs and editors",
        (IdeEditors, Lang::Ru) => "IDE и редакторы",
        (IdeEditors, Lang::Et) => "IDE-d ja redaktorid",
        (AiTools, Lang::En) => "AI tools",
        (AiTools, Lang::Ru) => "AI-инструменты",
        (AiTools, Lang::Et) => "AI-tööriistad",
        (DockerVm, Lang::En) => "Docker and VMs",
        (DockerVm, Lang::Ru) => "Docker и ВМ",
        (DockerVm, Lang::Et) => "Docker ja VM-id",
        (Mobile, Lang::En) => "Mobile development",
        (Mobile, Lang::Ru) => "Мобильная разработка",
        (Mobile, Lang::Et) => "Mobiiliarendus",
    }
}

pub fn moved_to_trash(lang: Lang, size: &str) -> String {
    match lang {
        Lang::En => format!(
            "Tidyroot moved {size} to Trash — run `tidyroot purge-trash --last` to delete permanently"
        ),
        Lang::Ru => format!(
            "Tidyroot переместил {size} в Корзину — выполните `tidyroot purge-trash --last`, чтобы удалить навсегда"
        ),
        Lang::Et => format!(
            "Tidyroot tõstis {size} prügikasti — jäädavaks kustutamiseks käivitage `tidyroot purge-trash --last`"
        ),
    }
}

/// Accepts `y`/`yes` and the language's own affirmative words, case-insensitively.
pub fn is_yes(answer: &str, lang: Lang) -> bool {
    let a = answer.trim().to_lowercase();
    a == "y" || a == "yes" || text(lang).yes_words.contains(&a.as_str())
}
