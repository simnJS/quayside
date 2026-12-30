//! Envoi d'une réponse par morceaux : la mémoire qu'elle tient est rendue quand elle est partie, quand le lecteur s'en
//! va, ou à la fin du délai s'il ne lit plus.

use axum::body::{Body, Bytes};
use futures_util::{Stream, StreamExt, stream};
use serde_json::Value;
use std::io;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

/// Taille d'un morceau
pub const CHUNK: usize = 64 << 10;

/// Corps de réponse fait de `chunks`, qui doivent être partis avant `until`. `keep` est gardé jusque-là. Une réponse
/// interrompue finit en erreur, jamais comme une réponse complète.
pub fn body(chunks: impl Stream<Item = io::Result<Bytes>> + Send + 'static, until: Instant, keep: impl Send + 'static) -> Body {
    // `None` marque la fin normale
    let (tx, rx) = mpsc::channel::<Option<io::Result<Bytes>>>(1);
    tokio::spawn(async move {
        let _keep = keep;
        let copy = async move {
            let mut chunks = std::pin::pin!(chunks);
            loop {
                let item = tokio::select! {
                    () = tx.closed() => return,
                    item = chunks.next() => item,
                };
                let last = !matches!(item, Some(Ok(_)));
                if tx.send(item).await.is_err() {
                    return;
                }
                if last {
                    return tx.closed().await;
                }
            }
        };
        let _ = timeout_at(until, copy).await;
    });
    Body::from_stream(stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Some(Some(item)) => Some((item, rx)),
            Some(None) => None,
            None => Some((Err(io::Error::other("answer interrupted")), rx)),
        }
    }))
}

/// Texte JSON d'une valeur, par morceaux ; ce qui est écrit est libéré au fur et à mesure
pub struct JsonChunks {
    stack: Vec<Frame>,
    out: Vec<u8>,
}

enum Frame {
    Value(Value),
    Array {
        items: std::vec::IntoIter<Value>,
        first: bool,
    },
    Object {
        fields: serde_json::map::IntoIter,
        first: bool,
    },
    /// Reste d'une chaîne, à partir de cet octet
    Text(String, usize),
}

impl JsonChunks {
    pub fn new(v: Value) -> Self {
        Self { stack: vec![Frame::Value(v)], out: Vec::new() }
    }

    fn step(&mut self, frame: Frame) {
        match frame {
            Frame::Value(Value::Array(a)) => {
                self.out.push(b'[');
                self.stack.push(Frame::Array { items: a.into_iter(), first: true });
            }
            Frame::Value(Value::Object(o)) => {
                self.out.push(b'{');
                self.stack.push(Frame::Object { fields: o.into_iter(), first: true });
            }
            Frame::Value(Value::String(s)) => {
                self.out.push(b'"');
                self.stack.push(Frame::Text(s, 0));
            }
            Frame::Value(v) => self.out.extend_from_slice(v.to_string().as_bytes()),
            Frame::Array { mut items, first } => match items.next() {
                None => self.out.push(b']'),
                Some(v) => {
                    self.comma(first);
                    self.stack.push(Frame::Array { items, first: false });
                    self.stack.push(Frame::Value(v));
                }
            },
            Frame::Object { mut fields, first } => match fields.next() {
                None => self.out.push(b'}'),
                Some((k, v)) => {
                    self.comma(first);
                    self.out.push(b'"');
                    self.escaped(&k);
                    self.out.extend_from_slice(b"\":");
                    self.stack.push(Frame::Object { fields, first: false });
                    self.stack.push(Frame::Value(v));
                }
            },
            Frame::Text(s, at) => {
                let mut end = s.len().min(at + CHUNK / 2);
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                self.escaped(&s[at..end]);
                if end == s.len() {
                    self.out.push(b'"');
                } else {
                    self.stack.push(Frame::Text(s, end));
                }
            }
        }
    }

    fn comma(&mut self, first: bool) {
        if !first {
            self.out.push(b',');
        }
    }

    /// Texte échappé, sans ses guillemets
    fn escaped(&mut self, s: &str) {
        let start = self.out.len();
        serde_json::to_writer(&mut self.out, s).expect("écriture en mémoire");
        self.out.pop();
        self.out.remove(start);
    }
}

impl Iterator for JsonChunks {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        while self.out.len() < CHUNK {
            let Some(frame) = self.stack.pop() else { break };
            self.step(frame);
        }
        (!self.out.is_empty()).then(|| std::mem::take(&mut self.out).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn meme_texte_que_serde_json() {
        for v in [
            json!(null),
            json!([]),
            json!({}),
            json!([[], {}, [1, -2.5, true, null], { "é\"\n": { "b": ["\u{1}\\"] }, "a": "x" }]),
            json!({ "long": "é\"\r\n".repeat(CHUNK), "list": vec![json!({ "k": "v" }); 20_000], "z": "" }),
        ] {
            let chunks: Vec<Bytes> = JsonChunks::new(v.clone()).collect();
            assert!(chunks.iter().all(|c| c.len() <= 5 * CHUNK), "morceaux bornés");
            assert_eq!(String::from_utf8(chunks.concat()).unwrap(), v.to_string());
        }
    }

    fn endless() -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
        stream::repeat_with(|| Ok(Bytes::from_static(b"x")))
    }

    async fn released(keep: &Arc<()>) {
        while Arc::strong_count(keep) > 1 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn garde_jusqu_a_la_fin() {
        let far = Instant::now() + Duration::from_secs(3600);
        let keep = Arc::new(());
        // Lue en entier
        let b = body(stream::iter([Ok(Bytes::from_static(b"ab")), Ok(Bytes::from_static(b"c"))]), far, keep.clone());
        assert_eq!(Arc::strong_count(&keep), 2);
        assert_eq!(axum::body::to_bytes(b, 10).await.unwrap(), "abc");
        released(&keep).await;
        // Abandonnée par le lecteur
        let mut b = body(endless(), far, keep.clone()).into_data_stream();
        b.next().await.unwrap().unwrap();
        assert_eq!(Arc::strong_count(&keep), 2);
        drop(b);
        released(&keep).await;
        // Délai passé sans que personne lise : rendue, et la réponse finit en erreur
        let b = body(endless(), Instant::now(), keep.clone());
        released(&keep).await;
        assert!(axum::body::to_bytes(b, usize::MAX).await.is_err());
        // Source en panne : erreur aussi
        let b = body(stream::iter([Err(io::Error::other("panne"))]), far, keep.clone());
        assert!(axum::body::to_bytes(b, 10).await.is_err());
    }
}
