// SPDX-License-Identifier: GPL-3.0-or-later

//! The vault's items as the window lists them, and the search over them.
//!
//! The items arrive once from `vault-items` and are searched here, keystroke by keystroke:
//! asking the daemon each time would make typing wait on a round trip. Every item gets a
//! lowercase haystack when it arrives, so a search over thousands of items is a pass of
//! substring tests and nothing else.

use std::cmp::Ordering;

use chaveiro_proto::VaultItem;

/// One listed item and what search reads of it.
#[derive(Debug, Clone)]
struct CatalogEntry {
    item: VaultItem,
    /// The name, lowercase: the sort key and the first thing a search looks at.
    name_key: String,
    /// Name, subtitle and URIs, lowercase, one per line.
    haystack: String,
}

impl CatalogEntry {
    fn new(item: VaultItem) -> Self {
        let name_key = item.name.to_lowercase();
        let mut haystack = name_key.clone();
        for text in item.subtitle.iter().chain(&item.uris) {
            haystack.push('\n');
            haystack.push_str(&text.to_lowercase());
        }
        Self { item, name_key, haystack }
    }
}

/// The items of the vault in the order the window lists them: by name in any case, then by
/// id so that equal names keep one order. Items whose name did not decrypt come last.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: Vec<CatalogEntry>,
}

fn listing_order(one: &CatalogEntry, other: &CatalogEntry) -> Ordering {
    (one.name_key.is_empty(), &one.name_key, &one.item.id).cmp(&(
        other.name_key.is_empty(),
        &other.name_key,
        &other.item.id,
    ))
}

impl Catalog {
    /// Lists `items`.
    #[must_use]
    pub fn new(items: Vec<VaultItem>) -> Self {
        let mut entries: Vec<CatalogEntry> = items.into_iter().map(CatalogEntry::new).collect();
        entries.sort_by(listing_order);
        Self { entries }
    }

    /// How many items there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The item at `index` of the listing order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&VaultItem> {
        self.entries.get(index).map(|entry| &entry.item)
    }

    /// Every item, in listing order.
    pub fn items(&self) -> impl ExactSizeIterator<Item = &VaultItem> {
        self.entries.iter().map(|entry| &entry.item)
    }

    /// The listing index of the item with `id`.
    #[must_use]
    pub fn position_of(&self, id: &str) -> Option<usize> {
        self.entries.iter().position(|entry| entry.item.id == id)
    }

    /// The listing indices of the items that match `query`, in the order to show them.
    ///
    /// Each word of the query has to appear in the item's name, subtitle or one of its
    /// URIs, in any case. Items whose name begins with the whole query come first, since
    /// that is usually the one being typed; within each group the listing order holds.
    /// An empty query matches everything.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return (0..self.entries.len()).collect();
        }
        let words: Vec<&str> = query.split_whitespace().collect();
        let mut leading = Vec::new();
        let mut others = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if !words.iter().all(|word| entry.haystack.contains(word)) {
                continue;
            }
            if entry.name_key.starts_with(&query) {
                leading.push(index);
            } else {
                others.push(index);
            }
        }
        leading.extend(others);
        leading
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::VaultItemType;

    use super::*;

    fn item(id: &str, name: &str, subtitle: Option<&str>, uris: &[&str]) -> VaultItem {
        VaultItem {
            id: id.into(),
            name: name.into(),
            item_type: VaultItemType::Login,
            subtitle: subtitle.map(str::to_owned),
            uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
            favorite: false,
            folder: None,
            filled_fields: None,
        }
    }

    fn sample() -> Catalog {
        Catalog::new(vec![
            item("4", "gitlab", Some("ana@work.example"), &["https://gitlab.example"]),
            item("1", "GitHub", Some("ana"), &["https://github.com"]),
            item("3", "", None, &[]),
            item("2", "Bank", Some("Ana Souza"), &[]),
            item("5", "Digital Ocean", Some("ops"), &["https://cloud.digitalocean.com"]),
        ])
    }

    fn names(catalog: &Catalog, indices: &[usize]) -> Vec<String> {
        indices
            .iter()
            .filter_map(|index| catalog.get(*index))
            .map(|item| item.name.clone())
            .collect()
    }

    #[test]
    fn items_are_listed_by_name_in_any_case_with_unreadable_ones_last() {
        let catalog = sample();
        let all = catalog.search("");
        assert_eq!(names(&catalog, &all), ["Bank", "Digital Ocean", "GitHub", "gitlab", ""]);
        assert_eq!(catalog.len(), 5);
        assert!(!catalog.is_empty());
        assert_eq!(catalog.items().count(), 5);
    }

    #[test]
    fn search_reads_name_subtitle_and_uris_in_any_case() {
        let catalog = sample();
        // Names that start with the query first; "diGITalocean.com" matches inside its URI.
        assert_eq!(names(&catalog, &catalog.search("GIT")), ["GitHub", "gitlab", "Digital Ocean"]);
        assert_eq!(names(&catalog, &catalog.search("work.example")), ["gitlab"]);
        assert_eq!(names(&catalog, &catalog.search("digitalocean.com")), ["Digital Ocean"]);
        assert_eq!(names(&catalog, &catalog.search("souza")), ["Bank"]);
        assert!(catalog.search("nothing like it").is_empty());
    }

    #[test]
    fn every_word_has_to_match_somewhere() {
        let catalog = sample();
        assert_eq!(names(&catalog, &catalog.search("ana gitlab")), ["gitlab"]);
        assert_eq!(names(&catalog, &catalog.search("  ana   hub ")), ["GitHub"]);
    }

    #[test]
    fn names_that_begin_with_the_query_come_first() {
        let catalog = sample();
        // "Digital Ocean" contains "git" but does not begin with it.
        assert_eq!(names(&catalog, &catalog.search("gi")), ["GitHub", "gitlab", "Digital Ocean"]);
    }

    #[test]
    fn equal_names_keep_their_order_by_id() {
        let catalog = Catalog::new(vec![
            item("b", "Mail", Some("second"), &[]),
            item("a", "mail", Some("first"), &[]),
        ]);
        let order: Vec<&str> = catalog.items().map(|item| item.id.as_str()).collect();
        assert_eq!(order, ["a", "b"]);
        assert_eq!(catalog.position_of("b"), Some(1));
        assert_eq!(catalog.position_of("zzz"), None);
    }

    #[test]
    fn an_empty_catalog_finds_nothing() {
        let catalog = Catalog::default();
        assert!(catalog.is_empty());
        assert!(catalog.search("").is_empty());
        assert!(catalog.get(0).is_none());
    }
}
