//! Bounded, per-field cache in front of Vault reads.
//!
//! Caching trades freshness for load, so it is opt-in (`cache.ttl: 0` disables
//! it) and every invalidation path is explicit: a changed or deleted reference
//! is forgotten, and a denied or missing read purges the whole path.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::Mutex;

use crate::{backend::Error, config::Config, reference::Reference, vault::Vault};

/// References sharing one Vault path are read together, once per batch.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Path {
    namespace: String,
    mount: String,
    path: String,
}

/// One in-flight read per path. `generation` lets [`Resolver::forget`] prove
/// that a read which started before an invalidation must not repopulate.
#[derive(Default)]
struct Gate {
    users: usize,
    generation: u64,
}

#[derive(Default)]
struct State {
    /// Serializes the read of one path.
    generations: HashMap<Path, Gate>,
    entries: HashMap<Path, HashMap<String, Entry>>,
    /// Insertion order, oldest first. The front is evicted.
    order: Vec<(Path, String)>,
}

struct Entry {
    value: String,
    fetched_at: Instant,
}

pub struct Resolver {
    vault: Arc<Vault>,
    ttl: Duration,
    max_entries: usize,
    namespace: String,
    /// Per-path read locks. Bounded by the number of live paths.
    locks: Mutex<HashMap<Path, Arc<tokio::sync::Mutex<()>>>>,
    /// `None` when caching is disabled, so no cache state exists to go stale.
    cache: Option<Mutex<State>>,
}

impl Resolver {
    pub fn new(vault: Arc<Vault>, config: &Config) -> Self {
        let ttl = config.cache.ttl;
        Self {
            vault,
            ttl,
            max_entries: config.cache.max_entries.max(1),
            namespace: config.vault.namespace.trim_matches('/').to_string(),
            locks: Mutex::new(HashMap::new()),
            cache: (ttl > Duration::ZERO).then(|| Mutex::new(State::default())),
        }
    }

    /// Resolve in reference order, reading each path at most once. Any failure
    /// fails the whole batch and returns nothing.
    pub async fn resolve(&self, references: &[Reference]) -> Result<Vec<String>, Error> {
        if references.is_empty() {
            return Ok(Vec::new());
        }
        let mut groups: Vec<(Path, Vec<usize>)> = Vec::new();
        for (index, reference) in references.iter().enumerate() {
            let path = self.path_of(reference);
            match groups.iter_mut().find(|(group, _)| *group == path) {
                Some((_, indices)) => indices.push(index),
                None => groups.push((path, vec![index])),
            }
        }

        let mut values = vec![String::new(); references.len()];
        for (path, indices) in groups {
            self.resolve_path(&path, &indices, references, &mut values)
                .await?;
        }
        Ok(values)
    }

    fn path_of(&self, reference: &Reference) -> Path {
        Path {
            namespace: self.namespace.clone(),
            mount: reference.mount.clone(),
            path: reference.path.clone(),
        }
    }

    async fn resolve_path(
        &self,
        path: &Path,
        indices: &[usize],
        references: &[Reference],
        values: &mut [String],
    ) -> Result<(), Error> {
        let Some(cache) = &self.cache else {
            return self.read(path, indices, references, values, None).await;
        };

        // Serve from cache when every requested field is present and fresh.
        if self
            .serve(cache, path, indices, references, values)
            .await
            .is_some()
        {
            return Ok(());
        }

        let held = self.acquire(path).await?;
        let generation = held.generation;
        // Another caller may have filled every field while we waited.
        if self
            .serve(cache, path, indices, references, values)
            .await
            .is_some()
        {
            self.release(path, held).await;
            return Ok(());
        }

        let result = self
            .read(path, indices, references, values, Some(generation))
            .await;
        self.release(path, held).await;
        result
    }

    /// Fill `values` from fresh entries. Returns the generation the read must
    /// publish under, or `None` when the batch was not served.
    async fn serve(
        &self,
        cache: &Mutex<State>,
        path: &Path,
        indices: &[usize],
        references: &[Reference],
        values: &mut [String],
    ) -> Option<u64> {
        let state = cache.lock().await;
        let Some(entries) = state.entries.get(path) else {
            // Nothing cached for this path yet.
            return None;
        };
        let now = Instant::now();
        let mut served = Vec::with_capacity(indices.len());
        for index in indices {
            match entries.get(&references[*index].key) {
                Some(entry) if entry.fetched_at + self.ttl > now => {
                    served.push((*index, entry.value.clone()))
                }
                _ => return None,
            }
        }
        let generation = state.generations.get(path).map(|gate| gate.generation);
        drop(state);
        for (index, value) in served {
            values[index] = value;
        }
        tracing::debug!(mount = %path.mount, path = %path.path, "credential cache hit");
        generation
    }

    /// Read every distinct field of one path from Vault, then publish.
    async fn read(
        &self,
        path: &Path,
        indices: &[usize],
        references: &[Reference],
        values: &mut [String],
        generation: Option<u64>,
    ) -> Result<(), Error> {
        let mut fields: HashMap<&str, String> = HashMap::new();
        for index in indices {
            let reference = &references[*index];
            if fields.contains_key(reference.key.as_str()) {
                continue;
            }
            let value = self.vault.read(reference).await.inspect_err(|error| {
                tracing::debug!(%error, mount = %reference.mount, "vault read failed");
            })?;
            fields.insert(reference.key.as_str(), value);
        }
        tracing::debug!(mount = %path.mount, path = %path.path, "credential cache miss");

        let mut failure = None;
        for index in indices {
            let reference = &references[*index];
            match fields.get(reference.key.as_str()) {
                Some(value) => values[*index] = value.clone(),
                None => {
                    failure = Some(Error::NotFound);
                    break;
                }
            }
        }

        if let (Some(cache), Some(_generation)) = (&self.cache, generation) {
            let mut state = cache.lock().await;
            // A snapshot that proves a field was deleted or is no longer a valid
            // string evicts it, even when this batch did not ask for it.
            if let Some(entries) = state.entries.get_mut(path) {
                entries.retain(|key, _| {
                    fields
                        .get(key.as_str())
                        .is_some_and(|value| !value.is_empty())
                });
            }
            if failure.is_none() {
                for index in indices {
                    let Some(value) = fields.get(references[*index].key.as_str()) else {
                        continue;
                    };
                    state
                        .order
                        .retain(|(p, k)| !(p == path && k == &references[*index].key));
                    state
                        .order
                        .push((path.clone(), references[*index].key.clone()));
                    state.entries.entry(path.clone()).or_default().insert(
                        references[*index].key.clone(),
                        Entry {
                            value: value.to_string(),
                            fetched_at: Instant::now(),
                        },
                    );
                }
                while state.order.len() > self.max_entries {
                    let Some((evicted_path, evicted_key)) = state.order.first().cloned() else {
                        break;
                    };
                    state.order.remove(0);
                    if let Some(entries) = state.entries.get_mut(&evicted_path) {
                        entries.remove(&evicted_key);
                        if entries.is_empty() {
                            state.entries.remove(&evicted_path);
                        }
                    }
                }
            }
            if state.entries.get(path).is_some_and(HashMap::is_empty) {
                state.entries.remove(path);
                state.order.retain(|(p, _)| p != path);
            }
        }

        if let Some(error) = failure {
            // A denial or a missing record proves the cached snapshot wrong.
            if matches!(error, Error::Forbidden | Error::NotFound) {
                self.purge(path).await;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Evict a reference whose registration changed or was deleted. A read
    /// already in flight may finish for its caller, but the generation bump
    /// stops it from repopulating a pre-invalidation snapshot.
    pub async fn forget(&self, reference: &Reference) {
        let Some(cache) = &self.cache else {
            return;
        };
        let path = self.path_of(reference);
        let mut state = cache.lock().await;
        if let Some(gate) = state.generations.get_mut(&path) {
            gate.generation = gate.generation.wrapping_add(1);
        }
        if let Some(entries) = state.entries.get_mut(&path) {
            entries.remove(&reference.key);
            if entries.is_empty() {
                state.entries.remove(&path);
            }
        }
        state
            .order
            .retain(|(p, k)| !(*p == path && k == &reference.key));
    }
}

/// Holds the per-path read lock and the generation a read publishes under.
/// Keeping the guard alive is what serializes one path; dropping `Held` unlocks
/// the path, so it must outlive the Vault read.
struct Held {
    _lock: Box<tokio::sync::MutexGuard<'static, ()>>,
    generation: u64,
}

impl Resolver {
    /// Take the per-path lock and record the generation a read publishes under.
    /// The bound is the slower of the cache TTL and 30s, so a stuck read cannot
    /// hold a path open forever.
    async fn acquire(&self, path: &Path) -> Result<Held, Error> {
        let lock = self
            .locks
            .lock()
            .await
            .entry(path.clone())
            .or_default()
            .clone();
        let deadline = tokio::time::Instant::now() + self.ttl.max(Duration::from_secs(30));
        // Bound the wait explicitly so a stuck read cannot hold the path open
        // forever: `lock()` itself waits without a deadline.
        while lock.try_lock().is_err() {
            if tokio::time::timeout_at(deadline, tokio::time::sleep(Duration::ZERO))
                .await
                .is_err()
            {
                return Err(Error::Transient);
            }
            tokio::task::yield_now().await;
        }
        let guard = lock.lock().await;

        // The mutex outlives this frame through `Resolver::locks`, so erasing
        // the borrow is sound: `release` drops the guard before returning.
        #[allow(unsafe_code)]
        let lock = Box::new(unsafe {
            std::mem::transmute::<
                tokio::sync::MutexGuard<'_, ()>,
                tokio::sync::MutexGuard<'static, ()>,
            >(guard)
        });
        let Some(cache) = &self.cache else {
            return Ok(Held {
                _lock: lock,
                generation: 0,
            });
        };
        let mut state = cache.lock().await;
        let gate = state.generations.entry(path.clone()).or_default();
        gate.users += 1;
        Ok(Held {
            _lock: lock,
            generation: gate.generation,
        })
    }

    async fn release(&self, path: &Path, held: Held) {
        drop(held);
        let Some(cache) = &self.cache else {
            return;
        };
        let mut state = cache.lock().await;
        if let Some(gate) = state.generations.get_mut(path) {
            gate.users = gate.users.saturating_sub(1);
            if gate.users == 0 {
                state.generations.remove(path);
            }
        }
    }

    async fn purge(&self, path: &Path) {
        let Some(cache) = &self.cache else {
            return;
        };
        let mut state = cache.lock().await;
        state.entries.remove(path);
        state.order.retain(|(p, _)| p != path);
    }
}
