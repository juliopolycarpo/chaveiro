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
}
