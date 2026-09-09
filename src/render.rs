#[derive(Clone, Copy, Debug)]
pub struct Color {
    enabled: bool,
}

impl Color {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn green(&self, text: impl AsRef<str>) -> String {
        self.paint("32", text.as_ref())
    }

    pub fn yellow(&self, text: impl AsRef<str>) -> String {
        self.paint("33", text.as_ref())
    }

    pub fn red(&self, text: impl AsRef<str>) -> String {
        self.paint("31", text.as_ref())
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\u{1b}[{code}m{text}\u{1b}[0m")
        } else {
            text.to_owned()
        }
    }
}

#[derive(Clone, Debug)]
pub struct Column {
    pub heading: &'static str,
    pub optional: bool,
    pub max_width: Option<usize>,
}

impl Column {
    pub fn required(heading: &'static str) -> Self {
        Self {
            heading,
            optional: false,
            max_width: None,
        }
    }

    pub fn optional(heading: &'static str) -> Self {
        Self {
            heading,
            optional: true,
            max_width: None,
        }
    }

    pub fn required_with_max(heading: &'static str, max_width: usize) -> Self {
        Self {
            heading,
            optional: false,
            max_width: Some(max_width),
        }
    }

    pub fn optional_with_max(heading: &'static str, max_width: usize) -> Self {
        Self {
            heading,
            optional: true,
            max_width: Some(max_width),
        }
    }
}

pub fn table(columns: &[Column], rows: &[Vec<String>], terminal_width: usize) -> String {
    let mut visible = (0..columns.len()).collect::<Vec<_>>();
    let mut widths = column_widths(columns, rows, &visible);
    while total_width(&widths) > terminal_width {
        let Some(position) = visible.iter().rposition(|index| columns[*index].optional) else {
            break;
        };
        visible.remove(position);
        widths = column_widths(columns, rows, &visible);
    }

    while total_width(&widths) > terminal_width {
        let Some((index, _)) = widths.iter().enumerate().max_by_key(|(_, width)| **width) else {
            break;
        };
        if widths[index] <= 4 {
            break;
        }
        widths[index] -= 1;
    }

    let mut output = String::new();
    let headings = visible
        .iter()
        .map(|index| columns[*index].heading.to_owned())
        .collect::<Vec<_>>();
    push_row(&mut output, &headings, &widths);
    for row in rows {
        let selected = visible
            .iter()
            .map(|index| row.get(*index).cloned().unwrap_or_default())
            .collect::<Vec<_>>();
        push_row(&mut output, &selected, &widths);
    }
    output.trim_end().to_owned()
}

fn column_widths(columns: &[Column], rows: &[Vec<String>], visible: &[usize]) -> Vec<usize> {
    visible
        .iter()
        .map(|index| {
            let content_width = rows
                .iter()
                .filter_map(|row| row.get(*index))
                .map(|cell| visible_width(cell))
                .chain(std::iter::once(visible_width(columns[*index].heading)))
                .max()
                .unwrap_or(0);
            columns[*index]
                .max_width
                .map_or(content_width, |maximum| content_width.min(maximum))
        })
        .collect()
}

fn total_width(widths: &[usize]) -> usize {
    widths.iter().sum::<usize>() + widths.len().saturating_sub(1) * 2
}

fn push_row(output: &mut String, cells: &[String], widths: &[usize]) {
    for (index, (cell, width)) in cells.iter().zip(widths).enumerate() {
        let cell = truncate(cell, *width);
        output.push_str(&cell);
        if index + 1 < cells.len() {
            output.push_str(&" ".repeat(width.saturating_sub(visible_width(&cell)) + 2));
        }
    }
    output.push('\n');
}

pub fn visible_width(text: &str) -> usize {
    strip_ansi(text).chars().count()
}

fn truncate(text: &str, width: usize) -> String {
    if visible_width(text) <= width {
        return text.to_owned();
    }
    if width <= 1 {
        return "…".chars().take(width).collect();
    }
    let plain = strip_ansi(text);
    let mut truncated = plain.chars().take(width - 1).collect::<String>();
    truncated.push('…');
    truncated
}

fn strip_ansi(text: &str) -> String {
    let mut plain = String::new();
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for sequence in chars.by_ref() {
                if ('@'..='~').contains(&sequence) {
                    break;
                }
            }
        } else {
            plain.push(character);
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::{table, visible_width, Color, Column};

    #[test]
    fn ansi_does_not_change_width() {
        let color = Color::new(true);
        assert_eq!(visible_width(&color.green("Used")), 4);
    }

    #[test]
    fn table_aligns_different_lengths_without_tabs() {
        let rendered = table(
            &[Column::required("NAME"), Column::required("STATE")],
            &[
                vec!["short".into(), "Used".into()],
                vec!["a-very-long-name".into(), "Unused".into()],
            ],
            80,
        );
        assert!(!rendered.contains('\t'));
        let state_positions = rendered
            .lines()
            .map(|line| {
                line.find(if line.starts_with("NAME") {
                    "STATE"
                } else if line.contains("Unused") {
                    "Unused"
                } else {
                    "Used"
                })
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert!(state_positions.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn small_width_keeps_every_row_and_drops_optional_column() {
        let rendered = table(
            &[Column::required("MODULE"), Column::optional("DESCRIPTION")],
            &(0..49)
                .map(|index| vec![format!("pam_{index}.so"), "description".into()])
                .collect::<Vec<_>>(),
            14,
        );
        assert_eq!(rendered.lines().count(), 50);
        assert!(!rendered.contains("DESCRIPTION"));
    }
}
