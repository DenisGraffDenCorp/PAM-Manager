use super::{Event, EventResult};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventFilter {
    pub username: Option<String>,
    pub service: Option<String>,
    pub result: Option<EventResult>,
    pub limit: usize,
}

impl Default for EventFilter {
    fn default() -> Self {
        Self {
            username: None,
            service: None,
            result: None,
            limit: 50,
        }
    }
}

impl EventFilter {
    pub fn apply(&self, events: Vec<Event>) -> Vec<Event> {
        events
            .into_iter()
            .filter(|event| {
                self.username
                    .as_ref()
                    .is_none_or(|value| event.username.as_ref() == Some(value))
                    && self
                        .service
                        .as_ref()
                        .is_none_or(|value| event.service.as_ref() == Some(value))
                    && self.result.is_none_or(|value| event.result == value)
            })
            .take(self.limit)
            .collect()
    }
}
