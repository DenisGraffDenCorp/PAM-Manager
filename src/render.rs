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

    pub fn dim(&self, text: impl AsRef<str>) -> String {
        self.paint("2", text.as_ref())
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
        if widths[index] <= 1 {
            break;
        }
        widths[index] -= 1;
    }

    let mut output = String::new();
    push_border(&mut output, '┌', '┬', '┐', &widths);
    let headings = visible
        .iter()
        .map(|index| columns[*index].heading.to_owned())
        .collect::<Vec<_>>();
    push_row(&mut output, &headings, &widths);
    push_border(&mut output, '├', '┼', '┤', &widths);
    for row in rows {
        let selected = visible
            .iter()
            .map(|index| row.get(*index).cloned().unwrap_or_default())
            .collect::<Vec<_>>();
        push_row(&mut output, &selected, &widths);
    }
    push_border(&mut output, '└', '┴', '┘', &widths);
    output.trim_end().to_owned()
}

fn column_widths(columns: &[Column], rows: &[Vec<String>], visible: &[usize]) -> Vec<usize> {
    visible
        .iter()
        .map(|index| {
            let content_width = rows
                .iter()
                .filter_map(|row| row.get(*index))
                .flat_map(|cell| cell.lines())
                .map(visible_width)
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
    widths.iter().sum::<usize>() + widths.len() * 3 + 1
}

fn push_border(output: &mut String, left: char, middle: char, right: char, widths: &[usize]) {
    output.push(left);
    for (index, width) in widths.iter().enumerate() {
        output.push_str(&"─".repeat(*width + 2));
        output.push(if index + 1 == widths.len() {
            right
        } else {
            middle
        });
    }
    output.push('\n');
}

fn push_row(output: &mut String, cells: &[String], widths: &[usize]) {
    let wrapped = cells
        .iter()
        .zip(widths)
        .map(|(cell, width)| wrap_cell(cell, *width))
        .collect::<Vec<_>>();
    let height = wrapped.iter().map(Vec::len).max().unwrap_or(1);
    for line_index in 0..height {
        output.push_str("│ ");
        for (column_index, (lines, width)) in wrapped.iter().zip(widths).enumerate() {
            let line = lines.get(line_index).map(String::as_str).unwrap_or("");
            output.push_str(line);
            if column_index + 1 < cells.len() {
                output.push_str(&" ".repeat(width.saturating_sub(visible_width(line)) + 1));
                output.push_str("│ ");
            } else {
                output.push_str(&" ".repeat(width.saturating_sub(visible_width(line)) + 1));
                output.push('│');
            }
        }
        output.push('\n');
    }
}

pub fn visible_width(text: &str) -> usize {
    strip_ansi(text).chars().count()
}

fn wrap_cell(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    text.split('\n')
        .flat_map(|line| wrap_line(line, width))
        .collect()
}

fn wrap_line(line: &str, width: usize) -> Vec<String> {
    if visible_width(line) <= width {
        return vec![line.to_owned()];
    }
    let mut remaining = strip_ansi(line).chars().collect::<Vec<_>>();
    let mut lines = Vec::new();
    while remaining.len() > width {
        let break_at = remaining[..=width]
            .iter()
            .rposition(|character| character.is_whitespace())
            .filter(|position| *position > 0)
            .unwrap_or(width);
        lines.push(remaining[..break_at].iter().collect());
        remaining.drain(..break_at);
        while remaining
            .first()
            .is_some_and(|character| character.is_whitespace())
        {
            remaining.remove(0);
        }
    }
    lines.push(remaining.iter().collect());
    lines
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
        assert_eq!(visible_width(&color.green("Referenced")), 10);
    }

    #[test]
    fn table_aligns_different_lengths_without_tabs() {
        let rendered = table(
            &[Column::required("NAME"), Column::required("STATE")],
            &[
                vec!["short".into(), "Referenced".into()],
                vec!["a-very-long-name".into(), "Not referenced".into()],
            ],
            80,
        );
        assert!(!rendered.contains('\t'));
        let state_positions = rendered
            .lines()
            .filter(|line| {
                line.contains("STATE")
                    || line.contains("Referenced")
                    || line.contains("Not referenced")
            })
            .map(|line| {
                line.find(if line.contains("STATE") {
                    "STATE"
                } else if line.contains("Not referenced") {
                    "Not referenced"
                } else {
                    "Referenced"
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
        assert_eq!(rendered.matches("pam_").count(), 49);
        assert!(!rendered.contains("DESCRIPTION"));
    }

    #[test]
    fn multiline_cells_create_aligned_continuation_rows() {
        let rendered = table(
            &[
                Column::required("MODULE"),
                Column::required("REFERENCED IN"),
            ],
            &[vec![
                "pam_device.so".into(),
                "login\nservice_two\nservice_three\nsu".into(),
            ]],
            80,
        );
        let lines = rendered.lines().collect::<Vec<_>>();
        let reference_column = lines
            .iter()
            .find(|line| line.contains("REFERENCED IN"))
            .unwrap()
            .find("REFERENCED IN")
            .unwrap();
        for value in ["login", "service_two", "service_three", "su"] {
            let line = lines.iter().find(|line| line.contains(value)).unwrap();
            assert_eq!(line.find(value).unwrap(), reference_column);
        }
    }

    #[test]
    fn wrapping_preserves_long_values_without_ellipsis() {
        let value = "service-name-that-is-much-longer-than-the-column";
        let rendered = table(
            &[Column::required_with_max("REFERENCE", 12)],
            &[vec![value.into()]],
            20,
        );
        assert!(!rendered.contains('…'));
        let reconstructed = rendered
            .lines()
            .filter(|line| line.starts_with('│'))
            .skip(1)
            .map(|line| line.trim_matches(|character| character == '│' || character == ' '))
            .collect::<String>();
        assert_eq!(reconstructed, value);
    }

    #[test]
    fn wrapping_prefers_word_boundaries_for_descriptions() {
        let rendered = table(
            &[Column::required_with_max("PURPOSE", 12)],
            &[vec!["regular SDDM login".into()]],
            20,
        );
        assert!(rendered.lines().any(|line| line.contains("regular SDDM")));
        assert!(rendered.lines().any(|line| line.contains("login")));
    }
}
