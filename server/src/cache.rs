//! Cache « stale-while-revalidate » partagé entre requêtes : valeur fraîche servie telle quelle, valeur périmée
//! servie pendant un rechargement en arrière-plan, un seul chargement à la fois par clé, tout vidé après écriture.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Entry<V> {
    value: V,
    at: Instant,
    refreshing: bool,
    generation: u64,
}

pub struct Swr<V> {
    inner: Arc<Mutex<Inner<V>>>,
    loading: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

struct Inner<V> {
    map: HashMap<String, Entry<V>>,
    generation: u64,
}

impl<V> Clone for Swr<V> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), loading: self.loading.clone() }
    }
}

impl<V> Default for Swr<V> {
    fn default() -> Self {
        Self { inner: Arc::new(Mutex::new(Inner { map: HashMap::new(), generation: 0 })), loading: Default::default() }
    }
}

impl<V: Clone + Send + 'static> Swr<V> {
    pub async fn get<F, Fut, E>(&self, key: &str, ttl: Duration, load: F) -> Result<V, E>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<V, E>> + Send + 'static,
        E: Send + 'static,
    {
        {
            let mut inner = self.inner.lock().unwrap();
            if let Some(e) = inner.map.get_mut(key) {
                if e.at.elapsed() < ttl {
                    return Ok(e.value.clone());
                }
                // Périmée : servie tout de suite, rechargée en arrière-plan (une fois)
                let value = e.value.clone();
                if !e.refreshing {
                    e.refreshing = true;
                    let generation = e.generation;
                    let me = self.clone();
                    let key = key.to_string();
                    tokio::spawn(async move {
                        let res = load().await;
                        let mut inner = me.inner.lock().unwrap();
                        let current = inner.generation;
                        if let Some(e) = inner.map.get_mut(&key) {
                            e.refreshing = false;
                            if let Ok(v) = res
                                && generation == current
                            {
                                e.value = v;
                                e.at = Instant::now();
                            }
                        }
                    });
                }
                return Ok(value);
            }
        }
        // Absente : un seul chargement par clé, les autres attendent son résultat
        let gate = self.loading.lock().await.entry(key.to_string()).or_default().clone();
        let _guard = gate.lock().await;
        if let Some(e) = self.inner.lock().unwrap().map.get(key) {
            return Ok(e.value.clone());
        }
        let generation = self.inner.lock().unwrap().generation;
        let value = load().await?;
        let mut inner = self.inner.lock().unwrap();
        if inner.generation == generation {
            inner.map.insert(key.to_string(), Entry { value: value.clone(), at: Instant::now(), refreshing: false, generation });
        }
        Ok(value)
    }

    /// Vide tout (après une écriture) ; un rechargement en cours n'écrasera pas la valeur suivante
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.generation += 1;
        inner.map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn frais_perime_vide() {
        let c: Swr<u32> = Swr::default();
        let n = Arc::new(AtomicU32::new(0));
        let load = {
            let n = n.clone();
            move || {
                let n = n.clone();
                async move { Ok::<_, ()>(n.fetch_add(1, Ordering::SeqCst) + 1) }
            }
        };
        assert_eq!(c.get("k", Duration::from_secs(60), load.clone()).await, Ok(1));
        assert_eq!(c.get("k", Duration::from_secs(60), load.clone()).await, Ok(1));
        // Périmée : ancienne valeur, puis la nouvelle après le rechargement
        assert_eq!(c.get("k", Duration::ZERO, load.clone()).await, Ok(1));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(c.get("k", Duration::from_secs(60), load.clone()).await, Ok(2));
        c.clear();
        assert_eq!(c.get("k", Duration::from_secs(60), load).await, Ok(3));
    }

    #[tokio::test]
    async fn erreur_non_gardee() {
        let c: Swr<u32> = Swr::default();
        assert_eq!(c.get("k", Duration::from_secs(60), || async { Err::<u32, _>("x") }).await, Err("x"));
        assert_eq!(c.get("k", Duration::from_secs(60), || async { Ok::<_, &str>(5) }).await, Ok(5));
    }
}
