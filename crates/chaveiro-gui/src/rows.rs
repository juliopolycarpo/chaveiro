// SPDX-License-Identifier: GPL-3.0-or-later

//! The item list as a Slint model that filters without copying.
//!
//! The rows of the whole vault are built once per listing; a search only swaps the list of
//! row indices to show. The window's `ListView` asks for the rows it draws, so a keystroke
//! costs one search over the catalog and one reset, whatever the size of the vault.

use std::cell::RefCell;

use slint::{Model, ModelNotify, ModelTracker};

/// Rows of type `T`, of which the indices in `visible` are shown, in that order.
pub struct FilteredRows<T> {
    rows: RefCell<Vec<T>>,
    visible: RefCell<Vec<usize>>,
    notify: ModelNotify,
}

impl<T> Default for FilteredRows<T> {
    fn default() -> Self {
        Self {
            rows: RefCell::new(Vec::new()),
            visible: RefCell::new(Vec::new()),
            notify: ModelNotify::default(),
        }
    }
}

impl<T: Clone + 'static> FilteredRows<T> {
    /// Replaces every row, showing those at `visible`.
    pub fn replace(&self, rows: Vec<T>, visible: Vec<usize>) {
        *self.rows.borrow_mut() = rows;
        *self.visible.borrow_mut() = visible;
        self.notify.reset();
    }

    /// Rewrites the rows in place, one for one with the ones held, telling the view only
    /// of the shown rows that changed: a list keeps its scroll position and what the user
    /// is pointing at. A different number of rows is a different list, and is replaced.
    pub fn rewrite(&self, rows: Vec<T>)
    where
        T: PartialEq,
    {
        let changed: Vec<usize> = {
            let held = self.rows.borrow();
            if held.len() != rows.len() {
                drop(held);
                let visible = self.visible.borrow().clone();
                self.replace(rows, visible);
                return;
            }
            self.visible
                .borrow()
                .iter()
                .enumerate()
                .filter(|(_, index)| held.get(**index) != rows.get(**index))
                .map(|(position, _)| position)
                .collect()
        };
        *self.rows.borrow_mut() = rows;
        for position in changed {
            self.notify.row_changed(position);
        }
    }

    /// Shows the rows at `visible`. Nothing happens when they are the ones shown.
    pub fn show(&self, visible: &[usize]) {
        if self.visible.borrow().as_slice() == visible {
            return;
        }
        visible.clone_into(&mut self.visible.borrow_mut());
        self.notify.reset();
    }
}

impl<T: Clone + 'static> Model for FilteredRows<T> {
    type Data = T;

    fn row_count(&self) -> usize {
        self.visible.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<T> {
        let index = *self.visible.borrow().get(row)?;
        self.rows.borrow().get(index).cloned()
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_follow_the_visible_indices() {
        let rows = FilteredRows::default();
        rows.replace(vec!["alpha", "beta", "gamma"], vec![0, 1, 2]);
        assert_eq!(rows.row_count(), 3);
        rows.show(&[2, 0]);
        assert_eq!(
            (rows.row_count(), rows.row_data(0), rows.row_data(1)),
            (2, Some("gamma"), Some("alpha"))
        );
        assert_eq!(rows.row_data(2), None, "(row past the end): expected none");
        rows.replace(vec!["delta"], vec![0, 5]);
        assert_eq!(rows.row_data(1), None, "(index past the rows): expected none");
    }

    #[test]
    fn rewriting_keeps_what_is_shown_and_takes_the_new_text() {
        let rows = FilteredRows::default();
        rows.replace(vec!["a 1m", "b 1m", "c 1m"], vec![2, 0]);
        rows.rewrite(vec!["a 2m", "b 2m", "c 1m"]);
        assert_eq!(
            (rows.row_count(), rows.row_data(0), rows.row_data(1)),
            (2, Some("c 1m"), Some("a 2m")),
            "(rewrite): expected the same two rows, in the same order, with the new text"
        );

        // A different number of rows is a different list: the rows are replaced and what
        // is shown stays as it was.
        rows.rewrite(vec!["a", "b"]);
        assert_eq!(
            (rows.row_count(), rows.row_data(0), rows.row_data(1)),
            (2, None, Some("a")),
            "(row count changed): expected index 2 to point past the rows"
        );
    }
}
