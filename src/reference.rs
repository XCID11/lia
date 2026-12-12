use std::{
    cell::OnceCell,
    collections::{HashMap, HashSet, VecDeque},
    fs::{File, Metadata},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, ThreadId},
    time::UNIX_EPOCH,
};

use anyhow::{Context, Result, anyhow, ensure};
use duckdb::{
    Config, Connection,
    arrow::{
        array::{
            Array, BooleanArray, BooleanBuilder, Int64Array, Int64Builder, RecordBatch,
            StringArray, StringBuilder,
        },
        datatypes::DataType,
    },
    vscalar::{ArrowFunctionSignature, VArrowScalar},
};
use flate2::bufread::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};

use crate::{
    ingest::{ImportOptions, LogFormat, ParserRule, ReferenceParser, decode_message},
    projection::{self, SelectedValue, Selection},
    query::Predicate,
};

const READ_AHEAD: usize = 2 * 1024 * 1024;
const READ_CHUNK: usize = 128 * 1024;
const MAX_RECORD_BYTES: i64 = 16 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_PREVIEW_CHARS: i64 = 16 * 1024;
const MAX_READERS: usize = 8;
static READ_GENERATION: AtomicU64 = AtomicU64::new(0);
static DUCKDB_LOWERCASE: OnceLock<Result<HashMap<char, char>, String>> = OnceLock::new();
const PATTERN_DIGEST_DOMAIN: &[u8] = b"lia:pattern-rust:v1:";
const FIELD_DIGEST_DOMAIN: &[u8] = b"lia:field-json:v2:";
const TUPLE_DIGEST_DOMAIN: &[u8] = b"lia:field-tuple-json:v1:";
const FIELD_PATHS_DIGEST_DOMAIN: &[u8] = b"lia:field-paths-json:v1:";
const FIELD_PREVIEW_CHARS: usize = 512;
pub(crate) const FIELD_SAMPLE_BYTES: i64 = 16 * 1024;
const FIELD_SAMPLE_REVERIFY_BYTES: u64 = 256 * 1024;
const FIELD_SAMPLE_GZIP_OFFSET: i64 = 1024 * 1024;

type ScalarResult = Result<Arc<dyn Array>, Box<dyn std::error::Error>>;
type GzipDecoder = MultiGzDecoder<BufReader<File>>;
type ReaderCache = Arc<Mutex<VecDeque<CacheEntry>>>;

pub(crate) fn register(conn: &Connection) -> Result<()> {
    let cache = ReaderCache::default();
    conn.register_scalar_function_with_state::<RawRecord>("lia_reference_raw", &cache)?;
    conn.register_scalar_function_with_state::<Preview>("lia_reference_preview", &cache)?;
    conn.register_scalar_function_with_state::<Contains>("lia_reference_contains", &cache)?;
    conn.register_scalar_function_with_state::<LiteralMask>("lia_reference_literal_mask", &cache)?;
    let predicate = Arc::new(PredicateState {
        readers: cache.clone(),
        compiled: Mutex::new(None),
    });
    conn.register_scalar_function_with_state::<ReferencePredicate>(
        "lia_reference_predicate",
        &predicate,
    )?;
    conn.register_scalar_function_with_state::<CachedPredicate>(
        "lia_cached_predicate",
        &predicate,
    )?;
    conn.register_scalar_function_with_state::<ExactDigest>("lia_reference_exact_sha256", &cache)?;
    conn.register_scalar_function_with_state::<NormalizedDigest>(
        "lia_reference_normalized_sha256",
        &cache,
    )?;
    conn.register_scalar_function_with_state::<PatternRecord<false>>(
        "lia_reference_pattern_sha256",
        &cache,
    )?;
    conn.register_scalar_function_with_state::<PatternRecord<true>>(
        "lia_reference_pattern_preview",
        &cache,
    )?;
    conn.register_scalar_function::<PatternText<false>>("lia_pattern_sha256")?;
    conn.register_scalar_function::<PatternText<true>>("lia_pattern_preview")?;
    conn.register_scalar_function_with_state::<ReferenceField<false>>(
        "lia_reference_field_sha256",
        &cache,
    )?;
    conn.register_scalar_function_with_state::<ReferenceField<true>>(
        "lia_reference_field_preview",
        &cache,
    )?;
    conn.register_scalar_function::<CachedField<false>>("lia_cached_field_sha256")?;
    conn.register_scalar_function::<CachedField<true>>("lia_cached_field_preview")?;
    conn.register_scalar_function_with_state::<ReferenceField<false, true>>(
        "lia_reference_tuple_sha256",
        &cache,
    )?;
    conn.register_scalar_function_with_state::<ReferenceField<true, true>>(
        "lia_reference_tuple_preview",
        &cache,
    )?;
    conn.register_scalar_function::<CachedField<false, true>>("lia_cached_tuple_sha256")?;
    conn.register_scalar_function::<CachedField<true, true>>("lia_cached_tuple_preview")?;
    conn.register_scalar_function_with_state::<ReferenceField<false, true, true>>(
        "lia_reference_field_paths_sha256",
        &cache,
    )?;
    conn.register_scalar_function_with_state::<ReferenceField<true, true, true>>(
        "lia_reference_field_paths_preview",
        &cache,
    )?;
    conn.register_scalar_function::<CachedField<false, true, true>>(
        "lia_cached_field_paths_sha256",
    )?;
    conn.register_scalar_function::<CachedField<true, true, true>>(
        "lia_cached_field_paths_preview",
    )?;
    conn.register_scalar_function::<ParsedFields>("lia_reference_fields")?;
    conn.register_scalar_function_with_state::<ReferenceProjection>(
        "lia_reference_projection",
        &cache,
    )?;
    conn.register_scalar_function::<CachedProjection>("lia_cached_projection")?;
    conn.register_scalar_function::<Normalized>("lia_reference_normalize")?;
    Ok(())
}

pub(crate) fn interrupt() {
    READ_GENERATION.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn read_generation() -> u64 {
    READ_GENERATION.load(Ordering::Relaxed)
}

pub(crate) fn check_interrupted(generation: u64) -> io::Result<()> {
    if generation != read_generation() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "source read interrupted",
        ));
    }
    Ok(())
}

pub(crate) fn modified_unix_ns(metadata: &Metadata) -> Option<i64> {
    let time = metadata.modified().ok()?;
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_nanos()).ok(),
        Err(error) => i64::try_from(error.duration().as_nanos())
            .ok()?
            .checked_neg(),
    }
}

pub(crate) fn file_identity(file: &File) -> io::Result<Option<String>> {
    let metadata = file.metadata()?;
    Ok(handle_identity(file, &metadata))
}

#[cfg(unix)]
pub(crate) fn metadata_identity(metadata: &Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    (metadata.ino() != 0 && metadata.ctime() != 0 && metadata.ctime_nsec() != 0).then(|| {
        format!(
            "unix:{}:{}:{}:{}",
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec()
        )
    })
}

#[cfg(not(unix))]
pub(crate) fn metadata_identity(_: &Metadata) -> Option<String> {
    None
}

#[cfg(not(windows))]
fn handle_identity(_: &File, metadata: &Metadata) -> Option<String> {
    metadata_identity(metadata)
}

#[cfg(windows)]
fn handle_identity(file: &File, _: &Metadata) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FILE_ID_INFO, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
    };

    fn information<T: Default>(file: &File, class: i32) -> Option<T> {
        let mut info = T::default();
        // These calls use the documented information class for T. The file
        // handle remains valid for the call, and Win32 fills T on success.
        let success = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                std::ptr::from_mut(&mut info).cast(),
                std::mem::size_of::<T>() as u32,
            )
        };
        (success != 0).then_some(info)
    }

    let id: FILE_ID_INFO = information(file, FileIdInfo)?;
    let basic: FILE_BASIC_INFO = information(file, FileBasicInfo)?;
    if id.FileId.Identifier.iter().all(|byte| *byte == 0) || basic.ChangeTime == 0 {
        return None;
    }
    let id_hex: String = id
        .FileId
        .Identifier
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!(
        "windows:{}:{id_hex}:{}",
        id.VolumeSerialNumber, basic.ChangeTime
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileSnapshot {
    size: u64,
    mtime: Option<i64>,
    identity: Option<String>,
}

impl FileSnapshot {
    fn for_file(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source is not a regular file",
            ));
        }
        Ok(Self::new(&metadata, handle_identity(file, &metadata)))
    }

    fn at_path(path: &Path) -> io::Result<Self> {
        let metadata = canonical_file_metadata(path)?;
        #[cfg(windows)]
        if metadata_identity(&metadata).is_none() {
            return Self::for_file(&File::open(path)?);
        }
        Ok(Self::new(&metadata, metadata_identity(&metadata)))
    }

    fn new(metadata: &Metadata, identity: Option<String>) -> Self {
        Self {
            size: metadata.len(),
            mtime: modified_unix_ns(metadata),
            identity,
        }
    }
}

fn canonical_file_metadata(path: &Path) -> io::Result<Metadata> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || path.canonicalize()? != path {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source path changed",
        ));
    }
    Ok(metadata)
}

pub(crate) struct SourceReader {
    stream: Stream,
    offset: u64,
    window_start: u64,
    window_len: usize,
    window: Vec<u8>,
}

enum Stream {
    Plain(File),
    Gzip(Option<Box<GzipDecoder>>),
}

impl SourceReader {
    #[cfg(test)]
    pub(crate) fn open(path: &Path, compressed: bool) -> io::Result<Self> {
        canonical_file_metadata(path)?;
        let file = File::open(path)?;
        let size = FileSnapshot::for_file(&file)?.size;
        Ok(Self::from_file(file, compressed, size))
    }

    fn from_file(file: File, compressed: bool, size: u64) -> Self {
        let stream = if compressed {
            Stream::Gzip(Some(Box::new(MultiGzDecoder::new(BufReader::new(file)))))
        } else {
            Stream::Plain(file)
        };
        let window_size = if compressed {
            READ_AHEAD
        } else {
            size.clamp(1, READ_AHEAD as u64) as usize
        };
        Self {
            stream,
            offset: 0,
            window_start: 0,
            window_len: 0,
            window: vec![0; window_size],
        }
    }

    fn file(&self) -> io::Result<&File> {
        match &self.stream {
            Stream::Plain(file) => Ok(file),
            Stream::Gzip(stream) => stream
                .as_ref()
                .map(|decoder| decoder.get_ref().get_ref())
                .ok_or_else(|| io::Error::other("source decoder could not be reopened")),
        }
    }

    #[cfg(test)]
    pub(crate) fn read_record(
        &mut self,
        offset: i64,
        length: i64,
        max_record_bytes: i64,
    ) -> io::Result<String> {
        self.read_record_at_generation(
            offset,
            length,
            max_record_bytes,
            READ_GENERATION.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    fn read_record_at_generation(
        &mut self,
        offset: i64,
        length: i64,
        max_record_bytes: i64,
        generation: u64,
    ) -> io::Result<String> {
        let range = RecordRange::new(offset, length, max_record_bytes)?;
        self.with_bytes(range.offset, range.captured, generation, |bytes| {
            decode_message(bytes, range.truncated).into_owned()
        })
    }

    fn preview(&mut self, range: RecordRange, chars: usize, generation: u64) -> io::Result<String> {
        // A UTF-8 character uses at most four bytes, and a complete frame may
        // have another two bytes for CRLF. The preview can end at a UTF-8 byte
        // boundary without changing any of its first `chars` decoded characters.
        let count = range
            .captured
            .min(chars.saturating_mul(4).saturating_add(2));
        let clipped = range.truncated || count < range.captured;
        self.with_bytes(range.offset, count, generation, |bytes| {
            let decoded = decode_message(bytes, clipped);
            let end = decoded
                .char_indices()
                .nth(chars)
                .map_or(decoded.len(), |(end, _)| end);
            decoded[..end].to_owned()
        })
    }

    fn contains_ascii(
        &mut self,
        range: RecordRange,
        needle: &AsciiNeedle,
        generation: u64,
    ) -> io::Result<bool> {
        let mut consumed = 0;
        while consumed < range.captured {
            let remaining = range.captured - consumed;
            // Leave both possible line-ending bytes in the final chunk.
            let count = if remaining == READ_CHUNK + 1 {
                READ_CHUNK - 1
            } else {
                remaining.min(READ_CHUNK)
            };
            let complete_frame = !range.truncated && count == remaining;
            let matched =
                self.with_bytes(range.offset + consumed as u64, count, generation, |bytes| {
                    let message = if complete_frame {
                        strip_line_ending(bytes)
                    } else {
                        bytes
                    };
                    needle.pattern.is_match(message)
                })?;
            if matched {
                return Ok(true);
            }
            if count == remaining {
                break;
            }
            consumed += count - needle.overlap;
        }
        Ok(false)
    }

    fn with_bytes<T>(
        &mut self,
        offset: u64,
        count: usize,
        generation: u64,
        visit: impl FnOnce(&[u8]) -> T,
    ) -> io::Result<T> {
        check_interrupted(generation)?;
        if count == 0 {
            return Ok(visit(&[]));
        }
        let mut window_start = offset;
        let start = offset
            .checked_sub(self.window_start)
            .filter(|start| *start <= self.window_len as u64);
        if let Some(start) = start {
            let start = start as usize;
            if start + count <= self.window_len {
                return Ok(visit(&self.window[start..start + count]));
            }
            if self.offset == self.window_start + self.window_len as u64 {
                // Keep the tail when a record crosses the read-ahead boundary.
                // Rewinding a gzip decoder would otherwise replay the whole prefix.
                self.window.copy_within(start..self.window_len, 0);
                self.window_len -= start;
            } else {
                self.seek_to(offset, generation)?;
                self.window_len = 0;
            }
        } else {
            window_start = self.read_ahead_start(offset, count);
            self.seek_to(window_start, generation)?;
            self.window_len = 0;
        }
        self.window_start = window_start;

        if count > self.window.len() {
            let mut bytes = vec![0; count];
            bytes[..self.window_len].copy_from_slice(&self.window[..self.window_len]);
            let n = fill_interrupted(&mut self.stream, &mut bytes[self.window_len..], generation)?;
            self.offset += n as u64;
            if n != count - self.window_len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short original record",
                ));
            }
            return Ok(visit(&bytes));
        }
        let n = fill_interrupted(
            &mut self.stream,
            &mut self.window[self.window_len..],
            generation,
        )?;
        self.window_len += n;
        self.offset += n as u64;
        let start = (offset - window_start) as usize;
        let end = start + count;
        if end > self.window_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short original record",
            ));
        }
        Ok(visit(&self.window[start..end]))
    }

    fn read_ahead_start(&self, offset: u64, count: usize) -> u64 {
        if !matches!(self.stream, Stream::Gzip(_)) {
            return offset;
        }
        // Align a fresh window so earlier records in the same block can reuse
        // it. Keep forward reads streaming when alignment would rewind them.
        let width = self.window.len() as u64;
        let inside = offset % width;
        let aligned = offset - inside;
        if inside + count as u64 <= width && (offset < self.offset || aligned >= self.offset) {
            aligned
        } else {
            offset
        }
    }

    fn seek_to(&mut self, offset: u64, generation: u64) -> io::Result<()> {
        match &mut self.stream {
            Stream::Plain(file) => {
                file.seek(SeekFrom::Start(offset))?;
                self.offset = offset;
            }
            Stream::Gzip(stream) => {
                if offset < self.offset {
                    let mut file = (*stream
                        .take()
                        .ok_or_else(|| io::Error::other("source decoder could not be reopened"))?)
                    .into_inner();
                    file.rewind()?;
                    *stream = Some(Box::new(MultiGzDecoder::new(file)));
                    self.offset = 0;
                }
                let mut block = [0; READ_CHUNK];
                while self.offset < offset {
                    let length = (offset - self.offset).min(READ_CHUNK as u64) as usize;
                    let skipped =
                        fill_interrupted(&mut self.stream, &mut block[..length], generation)?;
                    self.offset += skipped as u64;
                    if skipped != length {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "short original stream",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn fill_interrupted(
    stream: &mut impl Read,
    buffer: &mut [u8],
    generation: u64,
) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        check_interrupted(generation)?;
        let end = (filled + READ_CHUNK).min(buffer.len());
        match stream.read(&mut buffer[filled..end]) {
            Ok(0) => break,
            Ok(length) => filled += length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(file) => file.read(buffer),
            Self::Gzip(decoder) => decoder
                .as_mut()
                .ok_or_else(|| io::Error::other("source decoder could not be reopened"))?
                .read(buffer),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Revision<'a> {
    path: &'a str,
    size: u64,
    mtime: Option<i64>,
    compressed: bool,
    sha256: &'a str,
    identity: &'a str,
}

impl Revision<'_> {
    fn open(
        self,
        snapshot: &FileSnapshot,
        already_verified: bool,
        generation: u64,
    ) -> io::Result<Option<SourceReader>> {
        let mut file = File::open(self.path)?;
        if FileSnapshot::for_file(&file)? != *snapshot {
            return Err(io::Error::other("source changed while opening"));
        }
        let trusted =
            snapshot.identity.as_deref() == Some(self.identity) && snapshot.mtime == self.mtime;
        if !trusted && !already_verified {
            let mut hash = Sha256::new();
            let mut buffer = vec![0; READ_CHUNK];
            let mut read = 0;
            loop {
                let count = fill_interrupted(&mut file, &mut buffer, generation)?;
                if count == 0 {
                    break;
                }
                read += count as u64;
                hash.update(&buffer[..count]);
            }
            if read != snapshot.size || FileSnapshot::for_file(&file)? != *snapshot {
                return Err(io::Error::other(
                    "source changed while verifying its digest",
                ));
            }
            if format!("{:x}", hash.finalize()) != self.sha256 {
                return Ok(None);
            }
            file.rewind()?;
        }
        if FileSnapshot::at_path(Path::new(self.path))? != *snapshot {
            return Err(io::Error::other("source path changed while opening"));
        }
        Ok(Some(SourceReader::from_file(
            file,
            self.compressed,
            snapshot.size,
        )))
    }
}

struct CacheEntry {
    path: String,
    size: u64,
    mtime: Option<i64>,
    compressed: bool,
    sha256: String,
    identity: String,
    thread: ThreadId,
    observed: Option<FileSnapshot>,
    reader: Option<SourceReader>,
}

impl CacheEntry {
    fn new(revision: Revision<'_>, thread: ThreadId) -> Self {
        Self {
            path: revision.path.to_owned(),
            size: revision.size,
            mtime: revision.mtime,
            compressed: revision.compressed,
            sha256: revision.sha256.to_owned(),
            identity: revision.identity.to_owned(),
            thread,
            observed: None,
            reader: None,
        }
    }

    fn revision(&self) -> Revision<'_> {
        Revision {
            path: &self.path,
            size: self.size,
            mtime: self.mtime,
            compressed: self.compressed,
            sha256: &self.sha256,
            identity: &self.identity,
        }
    }

    fn resolve(
        &mut self,
        snapshot: Option<&FileSnapshot>,
        verified: bool,
        checked_in_vector: bool,
        generation: u64,
    ) -> io::Result<()> {
        let Some(snapshot) = snapshot else {
            self.observed = None;
            self.reader = None;
            return Ok(());
        };
        // Without a strong identity a prior batch's verification is not reusable.
        let stable = snapshot.identity.is_some() || checked_in_vector;
        if self.observed.as_ref() == Some(snapshot) && stable {
            match &self.reader {
                None => return Ok(()), // A stable negative digest result.
                Some(reader) if FileSnapshot::for_file(reader.file()?)? == *snapshot => {
                    return Ok(());
                }
                Some(_) => (),
            }
        }
        self.reader = self.revision().open(snapshot, verified, generation)?;
        self.observed = Some(snapshot.clone());
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct RecordRange {
    offset: u64,
    captured: usize,
    truncated: bool,
}

pub(crate) struct FieldSampleSource<'a> {
    pub(crate) path: &'a str,
    pub(crate) size: u64,
    pub(crate) mtime: Option<i64>,
    pub(crate) compressed: bool,
    pub(crate) sha256: &'a str,
    pub(crate) identity: &'a str,
}

pub(crate) enum FieldSample {
    Cached(String),
    Parsed(Value),
    ParseFailed,
    OriginalUnavailable,
    Limited,
}

pub(crate) fn field_sample(parser: &ReferenceParser, raw: &str) -> FieldSample {
    parser
        .projectable_fields(raw)
        .map_or(FieldSample::ParseFailed, FieldSample::Parsed)
}

pub(crate) fn sample_original_fields(
    source: FieldSampleSource<'_>,
    parser: &ReferenceParser,
    ranges: &[(i64, i64)],
) -> io::Result<Vec<FieldSample>> {
    let eligible = |offset: i64, length: i64| {
        (0..=FIELD_SAMPLE_BYTES).contains(&length)
            && offset >= 0
            && (!source.compressed || offset.saturating_add(length) <= FIELD_SAMPLE_GZIP_OFFSET)
    };
    let skipped = |eligible_result: fn() -> FieldSample| {
        ranges
            .iter()
            .map(|&(offset, length)| {
                if eligible(offset, length) {
                    eligible_result()
                } else {
                    FieldSample::Limited
                }
            })
            .collect()
    };
    if ranges
        .iter()
        .all(|&(offset, length)| !eligible(offset, length))
    {
        return Ok(skipped(|| FieldSample::Limited));
    }

    let path = Path::new(source.path);
    let Ok(snapshot) = FileSnapshot::at_path(path) else {
        return Ok(skipped(|| FieldSample::OriginalUnavailable));
    };
    if snapshot.size != source.size {
        return Ok(skipped(|| FieldSample::OriginalUnavailable));
    }
    let trusted =
        snapshot.identity.as_deref() == Some(source.identity) && snapshot.mtime == source.mtime;
    if !trusted && source.size > FIELD_SAMPLE_REVERIFY_BYTES {
        // An optional diagnostic must not verify an entire large original afresh.
        return Ok(skipped(|| FieldSample::Limited));
    }
    let generation = read_generation();
    let revision = Revision {
        path: source.path,
        size: source.size,
        mtime: source.mtime,
        compressed: source.compressed,
        sha256: source.sha256,
        identity: source.identity,
    };
    let mut reader = match revision.open(&snapshot, false, generation) {
        Ok(Some(reader)) => reader,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
        _ => return Ok(skipped(|| FieldSample::OriginalUnavailable)),
    };
    let mut samples = Vec::with_capacity(ranges.len());
    for &(offset, length) in ranges {
        check_interrupted(generation)?;
        let sample = if !eligible(offset, length) {
            FieldSample::Limited
        } else {
            match reader.with_bytes(offset as u64, length as usize, generation, |bytes| {
                field_sample(parser, &decode_message(bytes, false))
            }) {
                Ok(sample) => sample,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
                Err(_) => FieldSample::OriginalUnavailable,
            }
        };
        samples.push(sample);
    }
    if FileSnapshot::at_path(path).ok().as_ref() != Some(&snapshot) {
        return Ok(skipped(|| FieldSample::OriginalUnavailable));
    }
    Ok(samples)
}

impl RecordRange {
    fn new(offset: i64, length: i64, cap: i64) -> io::Result<Self> {
        if offset < 0 || length < 0 || !(1..=MAX_RECORD_BYTES).contains(&cap) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid record bounds",
            ));
        }
        Ok(Self {
            offset: offset as u64,
            captured: length.min(cap) as usize,
            truncated: length > cap,
        })
    }
}

fn strip_line_ending(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_suffix(b"\n")
        .map_or(bytes, |line| line.strip_suffix(b"\r").unwrap_or(line))
}

struct AsciiNeedle {
    pattern: regex::bytes::Regex,
    overlap: usize,
}

impl AsciiNeedle {
    fn new(needle: &str) -> io::Result<Self> {
        if !needle.is_ascii() || needle.is_empty() || needle.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ASCII search term must be 1–4096 bytes",
            ));
        }
        // DuckDB uses simple lowercase. Only İ and K map from non-ASCII to
        // ASCII, so matching their UTF-8 sequences preserves ASCII searches
        // over Unicode logs. Other non-ASCII bytes never match the needle.
        let mut expression = String::new();
        let mut longest_match = needle.len();
        for character in needle.chars() {
            match character.to_ascii_lowercase() {
                'i' => {
                    expression.push_str(r"(?:i|\xC4\xB0)");
                    longest_match += 1;
                }
                'k' => {
                    expression.push_str(r"(?:k|\xE2\x84\xAA)");
                    longest_match += 2;
                }
                _ => expression.push_str(&regex::escape(&character.to_string())),
            }
        }
        let pattern = regex::bytes::RegexBuilder::new(&expression)
            .unicode(false)
            .case_insensitive(true)
            .build()
            .map_err(io::Error::other)?;
        Ok(Self {
            pattern,
            overlap: longest_match - 1,
        })
    }
}

fn unicode_lowercase() -> Result<&'static HashMap<char, char>> {
    DUCKDB_LOWERCASE
        .get_or_init(|| {
            // Derive the non-ASCII simple lowercase mappings from the bundled
            // DuckDB version. Rust's full lowercase and Unicode version can
            // differ. Only changed code points are retained, and ASCII-only
            // searches never initialize this table.
            (|| -> Result<HashMap<char, char>> {
                let conn = Connection::open_in_memory_with_flags(
                    Config::default()
                        .threads(1)?
                        .enable_external_access(false)?,
                )?;
                let mut statement = conn.prepare(
                    "WITH codepoints AS (
                        SELECT range AS code FROM range(128, 55296)
                        UNION ALL
                        SELECT range AS code FROM range(57344, 1114112)
                     ), folded AS (
                        SELECT code, unicode(lower(chr(code::INTEGER))) AS lowercase
                        FROM codepoints
                     )
                     SELECT code, lowercase FROM folded WHERE lowercase <> code",
                )?;
                let pairs = statement
                    .query_map([], |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?)))?;
                let mut mappings = HashMap::new();
                for pair in pairs {
                    let (code, lowercase) = pair?;
                    let code = char::from_u32(code).ok_or_else(|| anyhow!("invalid codepoint"))?;
                    let lowercase = char::from_u32(lowercase)
                        .ok_or_else(|| anyhow!("invalid lowercase codepoint"))?;
                    mappings.insert(code, lowercase);
                }
                Ok(mappings)
            })()
            .map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|error| anyhow!("Failed to load DuckDB lowercase mappings: {error}"))
}

fn lowercase(text: &str, mapping: &HashMap<char, char>) -> String {
    let mut lower = String::with_capacity(text.len());
    lower.extend(text.chars().map(|value| {
        if value.is_ascii() {
            value.to_ascii_lowercase()
        } else {
            mapping.get(&value).copied().unwrap_or(value)
        }
    }));
    lower
}

enum LiteralNeedle {
    Ascii(AsciiNeedle),
    Unicode {
        lowercase: String,
        mapping: &'static HashMap<char, char>,
    },
}

impl LiteralNeedle {
    fn new(needle: &str) -> Result<Self> {
        if needle.is_ascii() {
            return Ok(Self::Ascii(AsciiNeedle::new(needle)?));
        }
        let mapping = unicode_lowercase()?;
        let lowercase = lowercase(needle, mapping);
        if lowercase.is_ascii() {
            return Ok(Self::Ascii(AsciiNeedle::new(&lowercase)?));
        }
        Ok(Self::Unicode { lowercase, mapping })
    }

    fn matches(
        &self,
        reader: &mut SourceReader,
        range: RecordRange,
        generation: u64,
    ) -> io::Result<bool> {
        match self {
            Self::Ascii(needle) => reader.contains_ascii(range, needle, generation),
            Self::Unicode {
                lowercase: needle,
                mapping,
            } => reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                let message = decode_message(bytes, range.truncated);
                !message.is_ascii() && lowercase(&message, mapping).contains(needle)
            }),
        }
    }

    fn matches_text(&self, text: &str, folded: &mut Option<String>) -> bool {
        match self {
            Self::Ascii(needle) => needle.pattern.is_match(text.as_bytes()),
            Self::Unicode {
                lowercase: needle,
                mapping,
            } => {
                !text.is_ascii()
                    && folded
                        .get_or_insert_with(|| lowercase(text, mapping))
                        .contains(needle)
            }
        }
    }
}

fn range_signature(
    extra: impl IntoIterator<Item = DataType>,
    result: DataType,
) -> Vec<ArrowFunctionSignature> {
    let mut parameters = vec![
        DataType::Utf8,
        DataType::Int64,
        DataType::Boolean,
        DataType::Int64,
        DataType::Int64,
        DataType::Int64,
        DataType::Int64,
        DataType::Utf8,
        DataType::Utf8,
    ];
    parameters.extend(extra);
    vec![ArrowFunctionSignature::exact(parameters, result)]
}

struct RawRecord;

impl VArrowScalar for RawRecord {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(None, DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        text_records(state, &input, |reader, range, _, generation| {
            reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                decode_message(bytes, range.truncated).into_owned()
            })
        })
    }
}

struct Preview;

impl VArrowScalar for Preview {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(Some(DataType::Int64), DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let cap = column::<Int64Array>(&input, 9)?;
        for cap in cap.iter().flatten() {
            if !(1..=MAX_PREVIEW_CHARS).contains(&cap) {
                return Err("Reference preview length is out of range.".into());
            }
        }
        text_records(state, &input, |reader, range, row, generation| {
            reader.preview(range, cap.value(row) as usize, generation)
        })
    }
}

struct Contains;

impl VArrowScalar for Contains {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(Some(DataType::Utf8), DataType::Boolean)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let terms = column::<StringArray>(&input, 9)?;
        let mut needles = HashMap::new();
        for needle in terms.iter().flatten() {
            if let std::collections::hash_map::Entry::Vacant(entry) = needles.entry(needle) {
                entry.insert(LiteralNeedle::new(needle)?);
            }
        }
        let mut result = BooleanBuilder::new();
        visit_records(
            state,
            &input,
            |reader, range, row, generation| {
                needles[terms.value(row)].matches(reader, range, generation)
            },
            |value| {
                result.append_option(value);
                Ok(())
            },
        )?;
        Ok(Arc::new(result.finish()))
    }
}

pub(crate) const MAX_LITERAL_PATTERNS: usize = 12;
pub(crate) const MAX_LITERAL_PATTERN_BYTES: usize = 256;

pub(crate) fn validate_literal_patterns(patterns: &[String]) -> Result<()> {
    ensure!(
        (1..=MAX_LITERAL_PATTERNS).contains(&patterns.len())
            && patterns
                .iter()
                .all(|pattern| (1..=MAX_LITERAL_PATTERN_BYTES).contains(&pattern.len())),
        "Use 1–{MAX_LITERAL_PATTERNS} literal patterns, each 1–{MAX_LITERAL_PATTERN_BYTES} bytes."
    );
    Ok(())
}

struct LiteralMask;

impl VArrowScalar for LiteralMask {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(Some(DataType::Utf8), DataType::Int64)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let specs = column::<StringArray>(&input, 9)?;
        let mut needle_sets = HashMap::new();
        for spec in specs.iter().flatten() {
            if let std::collections::hash_map::Entry::Vacant(entry) = needle_sets.entry(spec) {
                let patterns: Vec<String> = serde_json::from_str(spec)?;
                validate_literal_patterns(&patterns)?;
                let needles = patterns
                    .iter()
                    .map(|literal| LiteralNeedle::new(literal))
                    .collect::<Result<Vec<_>>>()?;
                entry.insert(needles);
            }
        }
        let mut result = Int64Builder::new();
        visit_records(
            state,
            &input,
            |reader, range, row, generation| {
                reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                    let message = decode_message(bytes, range.truncated);
                    let mut folded = None;
                    let mut mask = 0;
                    for (index, needle) in needle_sets[specs.value(row)].iter().enumerate() {
                        if needle.matches_text(&message, &mut folded) {
                            mask |= 1_i64 << index;
                        }
                    }
                    mask
                })
            },
            |value| {
                result.append_option(value);
                Ok(())
            },
        )?;
        Ok(Arc::new(result.finish()))
    }
}

const MAX_PREDICATE_NODES: usize = 32;
const MAX_PREDICATE_DEPTH: usize = 6;
const MAX_PREDICATE_REGEX_CACHE: usize = 512 * 1024;

enum CompiledExpr {
    Text(LiteralNeedle),
    Regex(regex::Regex),
    Field {
        target: FieldTarget,
        expected: String,
    },
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
}

impl CompiledExpr {
    fn new(predicate: &Predicate<String>) -> Result<Self> {
        let mut remaining = MAX_PREDICATE_NODES;
        Self::build(predicate, 1, &mut remaining)
    }

    fn build(predicate: &Predicate<String>, depth: usize, remaining: &mut usize) -> Result<Self> {
        ensure!(
            depth <= MAX_PREDICATE_DEPTH && *remaining > 0,
            "Compound selector supports at most {MAX_PREDICATE_NODES} terms and depth {MAX_PREDICATE_DEPTH}"
        );
        *remaining -= 1;
        Ok(match predicate {
            Predicate::Text { text } => {
                ensure!(
                    (1..=4096).contains(&text.len()),
                    "Search text must be 1–4096 bytes"
                );
                Self::Text(LiteralNeedle::new(text)?)
            }
            Predicate::Regex { pattern } => {
                ensure!(
                    (1..=512).contains(&pattern.len()),
                    "Search pattern must be 1–512 bytes"
                );
                let regex = regex::RegexBuilder::new(pattern)
                    .size_limit(MAX_PREDICATE_REGEX_CACHE)
                    .dfa_size_limit(MAX_PREDICATE_REGEX_CACHE)
                    .build()?;
                Self::Regex(regex)
            }
            Predicate::Field {
                field,
                path,
                value,
                value_json,
            } => {
                let value = value
                    .as_ref()
                    .filter(|_| value_json.is_none())
                    .context("Compiled field predicate requires a canonical value")?;
                ensure!(value.len() <= 4096, "Field match value exceeds 4096 bytes");
                Self::Field {
                    target: FieldTarget::new(field.as_deref(), path.as_deref())?,
                    expected: value.clone(),
                }
            }
            Predicate::And { terms } | Predicate::Or { terms } => {
                ensure!(
                    (1..=16).contains(&terms.len()),
                    "AND and OR require 1–16 terms"
                );
                let compiled = terms
                    .iter()
                    .map(|term| Self::build(term, depth + 1, remaining))
                    .collect::<Result<_>>()?;
                if matches!(predicate, Predicate::And { .. }) {
                    Self::And(compiled)
                } else {
                    Self::Or(compiled)
                }
            }
            Predicate::Not { term } => {
                Self::Not(Box::new(Self::build(term, depth + 1, remaining)?))
            }
        })
    }

    fn evaluate(&self, row: &mut PredicateRow<'_>) -> Option<bool> {
        match self {
            Self::Text(needle) => row
                .text
                .map(|text| needle.matches_text(text, &mut row.folded)),
            Self::Regex(regex) => row.text.map(|text| regex.is_match(text)),
            Self::Field { target, expected } => row.field_matches(target, expected),
            Self::And(terms) => Self::combine(terms, row, false),
            Self::Or(terms) => Self::combine(terms, row, true),
            Self::Not(term) => term.evaluate(row).map(|value| !value),
        }
    }

    fn combine(terms: &[Self], row: &mut PredicateRow<'_>, decisive: bool) -> Option<bool> {
        let mut unknown = false;
        for term in terms {
            match term.evaluate(row) {
                Some(value) if value == decisive => return Some(value),
                None => unknown = true,
                Some(_) => {}
            }
        }
        (!unknown).then_some(!decisive)
    }
}

pub(crate) fn validate_predicate(predicate: &Predicate<String>) -> Result<()> {
    CompiledExpr::new(predicate).map(|_| ())
}

struct CompiledPredicate {
    expr: CompiledExpr,
    uses_fields: bool,
}

#[derive(Default)]
struct PredicateState {
    readers: ReaderCache,
    compiled: Mutex<Option<(String, Arc<CompiledPredicate>)>>,
}

impl PredicateState {
    fn compile(&self, spec: &str) -> Result<Arc<CompiledPredicate>> {
        ensure!(spec.len() <= 8192, "Compound selector exceeds 8192 bytes");
        let mut compiled = self
            .compiled
            .lock()
            .map_err(|_| anyhow!("Compound selector cache was poisoned"))?;
        if let Some((current, predicate)) = compiled.as_ref()
            && current == spec
        {
            return Ok(predicate.clone());
        }
        // A canonical floating-point value must not be rounded a second time
        // while forwarding the bound selector to the batch evaluator.
        let predicate: Predicate<String> = serde_json::from_str(spec)?;
        let result = Arc::new(CompiledPredicate {
            expr: CompiledExpr::new(&predicate)?,
            uses_fields: predicate.uses_fields(),
        });
        *compiled = Some((spec.to_owned(), result.clone()));
        Ok(result)
    }
}

struct PredicateArguments<'a> {
    specs: &'a StringArray,
    loaded: Option<(&'a str, Arc<CompiledPredicate>)>,
}

impl<'a> PredicateArguments<'a> {
    fn new(input: &'a RecordBatch, index: usize) -> Result<Self> {
        Ok(Self {
            specs: column(input, index)?,
            loaded: None,
        })
    }

    fn at(&mut self, row: usize, state: &PredicateState) -> Result<&CompiledPredicate> {
        let spec = self.specs.value(row);
        if self
            .loaded
            .as_ref()
            .is_none_or(|(loaded, _)| *loaded != spec)
        {
            self.loaded = Some((spec, state.compile(spec)?));
        }
        Ok(&self.loaded.as_ref().expect("compound selector loaded").1)
    }
}

#[derive(Clone, Copy)]
enum FieldSource<'a> {
    Unknown,
    FromRecord(&'a ReferenceParser),
    Cached(&'a str),
}

enum PredicateFields<'a> {
    Parsed(Value),
    Cached(CachedFields<'a>),
}

struct PredicateRow<'a> {
    text: Option<&'a str>,
    fields: FieldSource<'a>,
    folded: Option<String>,
    parsed: OnceCell<Option<PredicateFields<'a>>>,
}

impl<'a> PredicateRow<'a> {
    fn new(text: Option<&'a str>, fields: FieldSource<'a>) -> Self {
        Self {
            text,
            fields,
            folded: None,
            parsed: OnceCell::new(),
        }
    }

    fn field_matches(&self, target: &FieldTarget, expected: &str) -> Option<bool> {
        let fields = self.parsed.get_or_init(|| match self.fields {
            FieldSource::Unknown => None,
            FieldSource::FromRecord(parser) => self
                .text
                .map(|text| PredicateFields::Parsed(parser.fields_value(text, false))),
            FieldSource::Cached(json) => CachedFields::parse(json, true).ok().map(|fields| {
                fields.map_or(
                    PredicateFields::Parsed(Value::Null),
                    PredicateFields::Cached,
                )
            }),
        });
        match fields.as_ref()? {
            PredicateFields::Cached(values) => target
                .cached(values)
                .ok()
                .map(|value| value == Some(expected)),
            PredicateFields::Parsed(values) => Some(
                target
                    .parsed(values)
                    .is_some_and(|value| exact_json_eq(value, expected)),
            ),
        }
    }
}

// Compare the parser's canonical value with the selector without hashing the
// record body or allocating a second copy of a long field.
struct JsonComparator<'a>(&'a [u8]);

fn exact_json_eq(value: &Value, expected: &str) -> bool {
    let mut comparator = JsonComparator(expected.as_bytes());
    serde_json::to_writer(&mut comparator, value).is_ok() && comparator.0.is_empty()
}

impl Write for JsonComparator<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .strip_prefix(bytes)
            .ok_or_else(|| io::Error::from(io::ErrorKind::WriteZero))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ReferencePredicate;

impl VArrowScalar for ReferencePredicate {
    type State = Arc<PredicateState>;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(
            [
                DataType::Boolean,
                DataType::Utf8,
                DataType::Utf8,
                DataType::Utf8,
                DataType::Utf8,
            ],
            DataType::Boolean,
        )
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let known_fields = column::<BooleanArray>(&input, 9)?;
        let mut parsers = ParserArguments::new(&input, 10)?;
        let mut predicates = PredicateArguments::new(&input, 13)?;
        let mut result = BooleanBuilder::new();
        visit_records(
            &state.readers,
            &input,
            |reader, range, row, generation| {
                if range.truncated {
                    return Ok(None);
                }
                let predicate = predicates.at(row, state).map_err(io::Error::other)?;
                let fields = if predicate.uses_fields && known_fields.value(row) {
                    FieldSource::FromRecord(parsers.at(row).map_err(io::Error::other)?)
                } else {
                    FieldSource::Unknown
                };
                reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                    let message = decode_message(bytes, false);
                    predicate
                        .expr
                        .evaluate(&mut PredicateRow::new(Some(&message), fields))
                })
            },
            |value| {
                result.append_option(value.flatten());
                Ok(())
            },
        )?;
        Ok(Arc::new(result.finish()))
    }
}

struct CachedPredicate;

impl VArrowScalar for CachedPredicate {
    type State = Arc<PredicateState>;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        vec![ArrowFunctionSignature::exact(
            vec![
                DataType::Utf8,
                DataType::Boolean,
                DataType::Utf8,
                DataType::Boolean,
                DataType::Boolean,
                DataType::Utf8,
                DataType::Utf8,
                DataType::Utf8,
                DataType::Utf8,
            ],
            DataType::Boolean,
        )]
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let text = column::<StringArray>(&input, 0)?;
        let text_present = column::<BooleanArray>(&input, 1)?;
        let parsed = column::<StringArray>(&input, 2)?;
        let parsed_present = column::<BooleanArray>(&input, 3)?;
        let known_fields = column::<BooleanArray>(&input, 4)?;
        let mut parsers = ParserArguments::new(&input, 5)?;
        let mut predicates = PredicateArguments::new(&input, 8)?;
        let generation = read_generation();
        let mut result = BooleanBuilder::new();
        for row in 0..input.num_rows() {
            check_interrupted(generation)?;
            if input.columns().iter().any(|column| column.is_null(row)) {
                result.append_null();
                continue;
            }
            let predicate = predicates.at(row, state)?;
            let raw = text_present.value(row).then(|| text.value(row));
            let fields = if predicate.uses_fields && known_fields.value(row) {
                if parsed_present.value(row) {
                    FieldSource::Cached(parsed.value(row))
                } else if raw.is_some() {
                    FieldSource::FromRecord(parsers.at(row)?)
                } else {
                    FieldSource::Unknown
                }
            } else {
                FieldSource::Unknown
            };
            result.append_option(predicate.expr.evaluate(&mut PredicateRow::new(raw, fields)));
        }
        Ok(Arc::new(result.finish()))
    }
}

struct ExactDigest;

impl VArrowScalar for ExactDigest {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(None, DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        text_records(state, &input, |reader, range, _, generation| {
            reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                format!(
                    "{:x}",
                    Sha256::digest(decode_message(bytes, range.truncated).as_bytes())
                )
            })
        })
    }
}

struct NormalizedDigest;

impl VArrowScalar for NormalizedDigest {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature(Some(DataType::Utf8), DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let options = column::<StringArray>(&input, 9)?;
        let mut previous = None;
        let mut parser = None;
        text_records(state, &input, |reader, range, row, generation| {
            let options = options.value(row);
            if previous != Some(options) {
                parser = Some(ReferenceParser::new(options, "text", "").map_err(io::Error::other)?);
                previous = Some(options);
            }
            let parser = parser.as_ref().expect("parser loaded");
            reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                let message = decode_message(bytes, range.truncated);
                format!("{:x}", Sha256::digest(parser.normalize(&message)))
            })
        })
    }
}

pub(crate) fn grouping_pattern(pattern: &str) -> Result<regex::Regex> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= 512,
        "pattern must be 1–512 bytes"
    );
    // RE2's Perl classes and word boundaries use ASCII by default. Explicit
    // classes preserve those meanings without disabling Unicode for dots,
    // character literals, or the rest of the pattern.
    let mut compatible = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            compatible.push(character);
            continue;
        }
        let Some(escaped) = chars.next() else {
            compatible.push(character);
            break;
        };
        match escaped {
            'd' => compatible.push_str(r"[0-9]"),
            'D' => compatible.push_str(r"[^0-9]"),
            'w' => compatible.push_str(r"[0-9A-Za-z_]"),
            'W' => compatible.push_str(r"[^0-9A-Za-z_]"),
            's' => compatible.push_str(r"[\t\n\f\r\x20]"),
            'S' => compatible.push_str(r"[^\t\n\f\r\x20]"),
            'b' => compatible.push_str(r"(?-u:\b)"),
            'B' => compatible.push_str(r"(?-u:\B)"),
            _ => {
                compatible.push(character);
                compatible.push(escaped);
            }
        }
    }
    Ok(regex::Regex::new(&compatible)?)
}

struct PatternArguments<'a> {
    patterns: &'a StringArray,
    compiled: HashMap<&'a str, regex::Regex>,
    lengths: Option<&'a Int64Array>,
}

impl<'a> PatternArguments<'a> {
    fn new(input: &'a RecordBatch, index: usize, preview: bool) -> Result<Self> {
        let patterns = column::<StringArray>(input, index)?;
        let mut compiled = HashMap::new();
        for pattern in patterns.iter().flatten() {
            if let std::collections::hash_map::Entry::Vacant(entry) = compiled.entry(pattern) {
                entry.insert(grouping_pattern(pattern)?);
            }
        }
        let lengths = preview
            .then(|| column::<Int64Array>(input, index + 1))
            .transpose()?;
        if let Some(lengths) = lengths {
            for length in lengths.iter().flatten() {
                ensure!(
                    (1..=MAX_PREVIEW_CHARS).contains(&length),
                    "pattern preview length is out of range"
                );
            }
        }
        Ok(Self {
            patterns,
            compiled,
            lengths,
        })
    }

    fn evaluate(&self, row: usize, text: &str) -> Option<String> {
        let matched = self.compiled[self.patterns.value(row)]
            .find(text)
            .map(|matched| matched.as_str())
            .filter(|matched| !matched.is_empty());
        if let Some(lengths) = self.lengths {
            let length = lengths.value(row) as usize;
            return matched.map(|matched| {
                let end = matched
                    .char_indices()
                    .nth(length)
                    .map_or(matched.len(), |(end, _)| end);
                matched[..end].to_owned()
            });
        }
        Some(matched.map_or_else(String::new, |matched| {
            let mut hasher = Sha256::new();
            hasher.update(PATTERN_DIGEST_DOMAIN);
            hasher.update(matched.as_bytes());
            format!("{:x}", hasher.finalize())
        }))
    }
}

struct PatternRecord<const PREVIEW: bool>;

impl<const PREVIEW: bool> VArrowScalar for PatternRecord<PREVIEW> {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        let mut parameters = vec![DataType::Utf8];
        parameters.extend(PREVIEW.then_some(DataType::Int64));
        range_signature(parameters, DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let pattern = PatternArguments::new(&input, 9, PREVIEW)?;
        nullable_text_records(state, &input, |reader, range, row, generation| {
            reader.with_bytes(range.offset, range.captured, generation, |bytes| {
                let message = decode_message(bytes, range.truncated);
                pattern.evaluate(row, &message)
            })
        })
    }
}

struct PatternText<const PREVIEW: bool>;

impl<const PREVIEW: bool> VArrowScalar for PatternText<PREVIEW> {
    type State = ();

    fn signatures() -> Vec<ArrowFunctionSignature> {
        let mut parameters = vec![DataType::Utf8, DataType::Utf8];
        parameters.extend(PREVIEW.then_some(DataType::Int64));
        vec![ArrowFunctionSignature::exact(parameters, DataType::Utf8)]
    }

    fn invoke(_: &(), input: RecordBatch) -> ScalarResult {
        let text = column::<StringArray>(&input, 0)?;
        let pattern = PatternArguments::new(&input, 1, PREVIEW)?;
        strings(input.num_rows(), |row| {
            if input.columns().iter().any(|column| column.is_null(row)) {
                return Ok(None);
            }
            Ok(pattern.evaluate(row, text.value(row)))
        })
    }
}

struct ParserArguments<'a> {
    format: &'a StringArray,
    options: &'a StringArray,
    headers: &'a StringArray,
    loaded: Option<((&'a str, &'a str, &'a str), ReferenceParser)>,
}

impl<'a> ParserArguments<'a> {
    fn new(input: &'a RecordBatch, start: usize) -> Result<Self> {
        Ok(Self {
            format: column(input, start)?,
            options: column(input, start + 1)?,
            headers: column(input, start + 2)?,
            loaded: None,
        })
    }

    fn at(&mut self, row: usize) -> Result<&ReferenceParser> {
        let source = (
            self.options.value(row),
            self.format.value(row),
            self.headers.value(row),
        );
        if !self.loaded.as_ref().is_some_and(|(key, _)| *key == source) {
            let parser = ReferenceParser::new(source.0, source.1, source.2)?;
            self.loaded = Some((source, parser));
        }
        Ok(&self.loaded.as_ref().expect("parser loaded").1)
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct FieldPreview {
    pub(crate) label: String,
    pub(crate) truncated: bool,
    pub(crate) field_type: String,
}

impl FieldPreview {
    fn new(label: &str, field_type: &str) -> Self {
        let clipped_at = label.char_indices().nth(FIELD_PREVIEW_CHARS);
        let end = clipped_at.map_or(label.len(), |(end, _)| end);
        Self {
            label: label[..end].to_owned(),
            truncated: clipped_at.is_some(),
            field_type: field_type.to_owned(),
        }
    }
}

// Keep enough bytes to resolve whether the first 512 characters exhaust the
// serialized value. A split UTF-8 character can only occur past this prefix.
#[derive(Default)]
struct JsonPrefix(Vec<u8>);

impl Write for JsonPrefix {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let limit = FIELD_PREVIEW_CHARS * 4 + 1;
        let count = bytes.len().min(limit - self.0.len());
        self.0.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn field_preview(value: &Value) -> serde_json::Result<FieldPreview> {
    let kind = match value {
        Value::Null => "NULL",
        Value::Bool(_) => "BOOLEAN",
        Value::Number(number) if number.is_u64() => "UBIGINT",
        Value::Number(number) if number.is_i64() => "BIGINT",
        Value::Number(_) => "DOUBLE",
        Value::String(text) => return Ok(FieldPreview::new(text, "VARCHAR")),
        Value::Array(_) => "ARRAY",
        Value::Object(_) => "OBJECT",
    };
    let mut prefix = JsonPrefix::default();
    if let Err(error) = serde_json::to_writer(&mut prefix, value)
        && error.io_error_kind() != Some(io::ErrorKind::WriteZero)
    {
        return Err(error);
    }
    Ok(FieldPreview::new(&String::from_utf8_lossy(&prefix.0), kind))
}

fn field_hasher() -> Sha256 {
    let mut digest = Sha256::new();
    digest.update(FIELD_DIGEST_DOMAIN);
    digest
}

pub(crate) fn field_key(value: &Value) -> serde_json::Result<String> {
    let mut digest = field_hasher();
    serde_json::to_writer(&mut digest, value)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn encode_field<const PREVIEW: bool>(value: Option<&Value>) -> serde_json::Result<String> {
    let Some(value) = value else {
        // An empty result means a verified record does not contain this key.
        // SQL NULL has a separate meaning for an unavailable original.
        return Ok(String::new());
    };
    if PREVIEW {
        return serde_json::to_string(&field_preview(value)?);
    }
    field_key(value)
}

fn encode_cached_field<const PREVIEW: bool>(json: &str, field: &str) -> serde_json::Result<String> {
    if !json.trim_start().starts_with('{') {
        return Ok(String::new());
    }
    // Materialization stores the parser's serialized fields. Borrow the
    // selected member verbatim: parsing a float a second time can change it.
    let fields: HashMap<String, &RawValue> = serde_json::from_str(json)?;
    let Some(value) = fields.get(field).map(|value| value.get()) else {
        return Ok(String::new());
    };
    if !PREVIEW {
        let mut digest = field_hasher();
        digest.update(value.as_bytes());
        return Ok(format!("{:x}", digest.finalize()));
    }
    serde_json::to_string(&cached_field_preview(value)?)
}

fn cached_field_preview(value: &str) -> serde_json::Result<FieldPreview> {
    let kind = match value.as_bytes()[0] {
        b'n' => "NULL",
        b't' | b'f' => "BOOLEAN",
        b'"' => {
            return Ok(FieldPreview::new(
                &serde_json::from_str::<String>(value)?,
                "VARCHAR",
            ));
        }
        b'[' => "ARRAY",
        b'{' => "OBJECT",
        _ if value.contains(['.', 'e', 'E']) => "DOUBLE",
        b'-' => "BIGINT",
        _ => "UBIGINT",
    };
    Ok(FieldPreview::new(value, kind))
}

pub(crate) fn validate_group_fields(fields: &[String]) -> Result<()> {
    ensure!((2..=4).contains(&fields.len()), "Group by 2–4 fields");
    validate_group_field_names(fields)
}

pub(crate) fn validate_group_field_paths(paths: &[String]) -> Result<()> {
    ensure!((1..=4).contains(&paths.len()), "Group by 1–4 field paths");
    validate_group_field_names(paths)?;
    for path in paths {
        parse_pointer(path)?;
    }
    Ok(())
}

fn validate_group_field_names(fields: &[String]) -> Result<()> {
    for (index, field) in fields.iter().enumerate() {
        ensure!(
            (1..=256).contains(&field.len()),
            "Field name must be 1–256 bytes"
        );
        ensure!(
            !fields[..index].contains(field),
            "Group fields must be distinct"
        );
    }
    Ok(())
}

pub(crate) fn parse_pointer(path: &str) -> Result<Vec<String>> {
    let segments = path
        .strip_prefix('/')
        .context("Field paths must be JSON Pointers starting with /")?;
    ensure!(
        segments.split('/').count() <= 16,
        "Field paths must have at most 16 segments"
    );
    segments
        .split('/')
        .map(|segment| {
            ensure!(
                segment
                    .split('~')
                    .skip(1)
                    .all(|part| part.starts_with(['0', '1'])),
                "Use ~0 for ~ and ~1 for / in a JSON Pointer segment"
            );
            Ok(segment.replace("~1", "/").replace("~0", "~"))
        })
        .collect()
}

pub(crate) fn array_index(segment: &str) -> Option<usize> {
    if segment == "0" || segment.starts_with(|c: char| ('1'..='9').contains(&c)) {
        segment.parse().ok()
    } else {
        None
    }
}

pub(crate) fn declared_sample_fields(
    format: &str,
    options: &str,
    headers: &str,
) -> Result<Option<Vec<String>>> {
    let options: ImportOptions = serde_json::from_str(options)?;
    match options.parser.map(|parser| parser.rule) {
        Some(ParserRule::Regex { pattern }) => Ok(Some(
            regex::Regex::new(&pattern)?
                .capture_names()
                .flatten()
                .map(str::to_owned)
                .collect(),
        )),
        Some(ParserRule::WebAccess) => Ok(Some(
            crate::access_log::LINE
                .capture_names()
                .flatten()
                .map(str::to_owned)
                .collect(),
        )),
        Some(ParserRule::Delimited { fields, .. }) => Ok(Some(fields)),
        Some(ParserRule::KeyValue) => Ok(None),
        Some(ParserRule::Native) | None => match format.parse::<LogFormat>()? {
            LogFormat::Csv | LogFormat::Tsv if !headers.is_empty() => {
                let headers: Vec<String> = serde_json::from_str(headers)?;
                let mut unique = HashSet::new();
                let complete = !headers.is_empty()
                    && headers
                        .iter()
                        .all(|name| !name.is_empty() && unique.insert(name.as_str()));
                Ok(complete.then_some(headers))
            }
            LogFormat::Text => Ok(Some(Vec::new())),
            _ => Ok(None),
        },
    }
}

pub(crate) struct FieldTarget {
    pub(crate) name: String,
    pub(crate) path: Option<Vec<String>>,
}

impl FieldTarget {
    pub(crate) fn new(field: Option<&str>, path: Option<&str>) -> Result<Self> {
        let name = match (field, path) {
            (Some(name), None) | (None, Some(name)) => name,
            _ => anyhow::bail!("Field predicate requires exactly one of field or path"),
        };
        ensure!(
            (1..=256).contains(&name.len()),
            "Field name or path must be 1–256 bytes"
        );
        Ok(Self {
            name: name.to_owned(),
            path: path.map(parse_pointer).transpose()?,
        })
    }

    fn parsed<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        match &self.path {
            Some(path) => projection::value_at(value, path),
            None => value.get(&self.name),
        }
    }

    fn cached<'a>(&self, fields: &CachedFields<'a>) -> serde_json::Result<Option<&'a str>> {
        match (&self.path, fields) {
            (Some(path), _) => fields.at_path(path),
            (None, CachedFields::Object(members)) => {
                Ok(members.get(&self.name).map(|value| value.get()))
            }
            (None, CachedFields::Array(_)) => Ok(None),
        }
    }
}

pub(crate) struct DiagnosticField {
    pub(crate) target: FieldTarget,
    pub(crate) expected: Option<String>,
}

impl DiagnosticField {
    pub(crate) fn declared_type(&self, fields: &[String]) -> Option<&'static str> {
        let name = match self.target.path.as_deref() {
            None => &self.target.name,
            Some([name]) => name,
            _ => return None,
        };
        fields.contains(name).then_some("string")
    }

    pub(crate) fn expected_type(&self) -> Option<&'static str> {
        self.expected.as_deref().map(diagnostic_json_type)
    }
}

pub(crate) struct FieldObservation {
    pub(crate) kind: &'static str,
    pub(crate) equal: bool,
}

fn diagnostic_json_type(json: &str) -> &'static str {
    match json.trim_start().as_bytes().first() {
        Some(b'"') => "string",
        Some(b'n') => "null",
        Some(b't' | b'f') => "boolean",
        Some(b'{') => "object",
        Some(b'[') => "array",
        _ if json.contains(['.', 'e', 'E']) => "number",
        _ => "integer",
    }
}

fn diagnostic_value_type(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "string",
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Object(_) => "object",
        Value::Array(_) => "array",
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
    }
}

impl FieldSample {
    pub(crate) fn observe(
        &self,
        fields: &[&DiagnosticField],
    ) -> serde_json::Result<Vec<Option<FieldObservation>>> {
        match self {
            Self::Cached(raw) => {
                let cached = CachedFields::parse(raw, true)?;
                fields
                    .iter()
                    .map(|field| {
                        let value = cached
                            .as_ref()
                            .map(|values| field.target.cached(values))
                            .transpose()?
                            .flatten();
                        Ok(value.map(|value| FieldObservation {
                            kind: diagnostic_json_type(value),
                            equal: field.expected.as_deref() == Some(value),
                        }))
                    })
                    .collect()
            }
            Self::Parsed(fields_value) => Ok(fields
                .iter()
                .map(|field| {
                    let value = field.target.parsed(fields_value);
                    value.map(|value| {
                        let equal = field
                            .expected
                            .as_deref()
                            .is_some_and(|expected| exact_json_eq(value, expected));
                        FieldObservation {
                            kind: diagnostic_value_type(value),
                            equal,
                        }
                    })
                })
                .collect()),
            _ => unreachable!("Only parsed sample records can be observed"),
        }
    }
}

struct TupleField {
    name: String,
    segments: Vec<String>,
}

impl TupleField {
    fn in_value<'a>(&self, value: &'a Value, paths: bool) -> Option<TupleValue<'a>> {
        if !paths {
            return value.get(&self.name).map(TupleValue::Parsed);
        }
        projection::value_at(value, &self.segments).map(TupleValue::Parsed)
    }

    fn in_cached<'a>(
        &self,
        fields: &CachedFields<'a>,
    ) -> serde_json::Result<Option<TupleValue<'a>>> {
        Ok(fields.at_path(&self.segments)?.map(TupleValue::Canonical))
    }
}

enum CachedFields<'a> {
    Object(HashMap<String, &'a RawValue>),
    Array(Vec<&'a RawValue>),
}

impl<'a> CachedFields<'a> {
    fn parse(raw: &'a str, arrays: bool) -> serde_json::Result<Option<Self>> {
        Ok(match raw.trim_start().as_bytes().first() {
            Some(b'{') => Some(Self::Object(serde_json::from_str(raw)?)),
            Some(b'[') if arrays => Some(Self::Array(serde_json::from_str(raw)?)),
            _ => None,
        })
    }

    fn get(&self, segment: &str) -> Option<&'a RawValue> {
        match self {
            Self::Object(fields) => fields.get(segment).copied(),
            Self::Array(items) => items.get(array_index(segment)?).copied(),
        }
    }

    fn at_path(&self, path: &[String]) -> serde_json::Result<Option<&'a str>> {
        let mut value = self.get(&path[0]);
        for segment in &path[1..] {
            let Some(raw) = value else { return Ok(None) };
            value = Self::parse(raw.get(), true)?.and_then(|members| members.get(segment));
        }
        Ok(value.map(RawValue::get))
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct TupleFieldPreview {
    pub(crate) field: String,
    #[serde(flatten)]
    pub(crate) value: FieldPreview,
}

enum TupleValue<'a> {
    Parsed(&'a Value),
    Canonical(&'a str),
}

fn encode_tuple<'a, const PREVIEW: bool>(
    fields: &[TupleField],
    paths: bool,
    get: impl Fn(&TupleField) -> serde_json::Result<Option<TupleValue<'a>>>,
) -> serde_json::Result<String> {
    if PREVIEW {
        let mut preview = Vec::with_capacity(fields.len());
        for field in fields {
            let Some(value) = get(field)? else {
                return Ok(String::new());
            };
            let value = match value {
                TupleValue::Parsed(value) => field_preview(value)?,
                TupleValue::Canonical(value) => cached_field_preview(value)?,
            };
            preview.push(TupleFieldPreview {
                field: field.name.clone(),
                value,
            });
        }
        return serde_json::to_string(&preview);
    }
    let mut digest = Sha256::new();
    digest.update(if paths {
        FIELD_PATHS_DIGEST_DOMAIN
    } else {
        TUPLE_DIGEST_DOMAIN
    });
    digest.update(b"[");
    for (index, field) in fields.iter().enumerate() {
        let Some(value) = get(field)? else {
            return Ok(String::new());
        };
        if index > 0 {
            digest.update(b",");
        }
        digest.update(b"[");
        serde_json::to_writer(&mut digest, &field.name)?;
        digest.update(b",");
        match value {
            TupleValue::Parsed(value) => serde_json::to_writer(&mut digest, value)?,
            TupleValue::Canonical(value) => digest.update(value.as_bytes()),
        }
        digest.update(b"]");
    }
    digest.update(b"]");
    Ok(format!("{:x}", digest.finalize()))
}

pub(crate) fn field_path_key(path: &str, value: &Value) -> Result<String> {
    let field = TupleField {
        name: path.to_owned(),
        segments: parse_pointer(path)?,
    };
    Ok(encode_tuple::<false>(&[field], true, |_| {
        Ok(Some(TupleValue::Parsed(value)))
    })?)
}

struct FieldArguments<'a> {
    names: &'a StringArray,
    tuple: Option<(&'a str, Vec<TupleField>)>,
}

impl<'a> FieldArguments<'a> {
    fn new(input: &'a RecordBatch, index: usize) -> Result<Self> {
        Ok(Self {
            names: column(input, index)?,
            tuple: None,
        })
    }

    fn tuple_at(&mut self, row: usize, paths: bool) -> Result<&[TupleField]> {
        let source = self.names.value(row);
        if self
            .tuple
            .as_ref()
            .is_none_or(|(prior, _)| *prior != source)
        {
            let names: Vec<String> = serde_json::from_str(source)?;
            if paths {
                validate_group_field_paths(&names)?;
            } else {
                validate_group_fields(&names)?;
            }
            let fields = names
                .into_iter()
                .map(|name| {
                    let segments = if paths {
                        parse_pointer(&name)?
                    } else {
                        vec![name.clone()]
                    };
                    Ok(TupleField { name, segments })
                })
                .collect::<Result<Vec<_>>>()?;
            self.tuple = Some((source, fields));
        }
        Ok(&self.tuple.as_ref().expect("group tuple loaded").1)
    }
}

struct ReferenceField<const PREVIEW: bool, const TUPLE: bool = false, const PATHS: bool = false>;

impl<const PREVIEW: bool, const TUPLE: bool, const PATHS: bool> VArrowScalar
    for ReferenceField<PREVIEW, TUPLE, PATHS>
{
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature([const { DataType::Utf8 }; 4], DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let mut parsers = ParserArguments::new(&input, 9)?;
        let mut selection = FieldArguments::new(&input, 12)?;
        text_records(state, &input, |reader, range, row, generation| {
            let parser = parsers.at(row).map_err(io::Error::other)?;
            let name = selection.names.value(row);
            let tuple = if TUPLE {
                Some(selection.tuple_at(row, PATHS).map_err(io::Error::other)?)
            } else {
                None
            };
            reader
                .with_bytes(range.offset, range.captured, generation, |bytes| {
                    let message = decode_message(bytes, range.truncated);
                    let fields = parser.fields_value(&message, range.truncated);
                    if let Some(tuple) = tuple {
                        encode_tuple::<PREVIEW>(tuple, PATHS, |field| {
                            Ok(field.in_value(&fields, PATHS))
                        })
                    } else {
                        encode_field::<PREVIEW>(fields.get(name))
                    }
                })?
                .map_err(io::Error::other)
        })
    }
}

struct CachedField<const PREVIEW: bool, const TUPLE: bool = false, const PATHS: bool = false>;

impl<const PREVIEW: bool, const TUPLE: bool, const PATHS: bool> VArrowScalar
    for CachedField<PREVIEW, TUPLE, PATHS>
{
    type State = ();

    fn signatures() -> Vec<ArrowFunctionSignature> {
        let mut parameters = vec![DataType::Utf8, DataType::Boolean];
        parameters.extend([const { DataType::Utf8 }; 4]);
        vec![ArrowFunctionSignature::exact(parameters, DataType::Utf8)]
    }

    fn invoke(_: &(), input: RecordBatch) -> ScalarResult {
        let payload = column::<StringArray>(&input, 0)?;
        let parsed = column::<BooleanArray>(&input, 1)?;
        let mut parsers = ParserArguments::new(&input, 2)?;
        let mut selection = FieldArguments::new(&input, 5)?;
        strings(input.num_rows(), |row| {
            if input.columns().iter().any(|column| column.is_null(row)) {
                return Ok(None);
            }
            let name = selection.names.value(row);
            let bytes = payload.value(row);
            if TUPLE {
                let tuple = selection.tuple_at(row, PATHS)?;
                if parsed.value(row) {
                    let Some(fields) = CachedFields::parse(bytes, PATHS)? else {
                        return Ok(Some(String::new()));
                    };
                    return Ok(Some(encode_tuple::<PREVIEW>(tuple, PATHS, |field| {
                        field.in_cached(&fields)
                    })?));
                }
                let fields = parsers.at(row)?.fields_value(bytes, false);
                return Ok(Some(encode_tuple::<PREVIEW>(tuple, PATHS, |field| {
                    Ok(field.in_value(&fields, PATHS))
                })?));
            }
            if parsed.value(row) {
                return Ok(Some(encode_cached_field::<PREVIEW>(bytes, name)?));
            }
            let fields = parsers.at(row)?.fields_value(bytes, false);
            Ok(Some(encode_field::<PREVIEW>(fields.get(name))?))
        })
    }
}

struct ProjectionArguments<'a> {
    specs: &'a StringArray,
    loaded: Option<(&'a str, Selection)>,
}

impl<'a> ProjectionArguments<'a> {
    fn new(input: &'a RecordBatch, start: usize) -> Result<Self> {
        Ok(Self {
            specs: column(input, start)?,
            loaded: None,
        })
    }

    fn at(&mut self, row: usize) -> Result<&Selection> {
        let spec = self.specs.value(row);
        if self.loaded.as_ref().is_none_or(|(key, _)| *key != spec) {
            self.loaded = Some((spec, Selection::from_spec(spec)?));
        }
        Ok(&self.loaded.as_ref().expect("field selection loaded").1)
    }
}

struct ReferenceProjection;

impl VArrowScalar for ReferenceProjection {
    type State = ReaderCache;

    fn signatures() -> Vec<ArrowFunctionSignature> {
        range_signature([const { DataType::Utf8 }; 4], DataType::Utf8)
    }

    fn volatile() -> bool {
        true
    }

    fn invoke(state: &Self::State, input: RecordBatch) -> ScalarResult {
        let mut parsers = ParserArguments::new(&input, 9)?;
        let mut selection = ProjectionArguments::new(&input, 12)?;
        text_records(state, &input, |reader, range, row, generation| {
            let parser = parsers.at(row).map_err(io::Error::other)?;
            let selection = selection.at(row).map_err(io::Error::other)?;
            reader
                .with_bytes(
                    range.offset,
                    range.captured,
                    generation,
                    |bytes| -> Result<String> {
                        if range.truncated {
                            return Ok(projection::unavailable("record_truncated").to_string());
                        }
                        let message = decode_message(bytes, false);
                        Ok(selection.project_record(parser, &message)?.to_string())
                    },
                )?
                .map_err(io::Error::other)
        })
    }
}

struct CachedProjection;

impl VArrowScalar for CachedProjection {
    type State = ();

    fn signatures() -> Vec<ArrowFunctionSignature> {
        let mut parameters = vec![DataType::Utf8, DataType::Boolean];
        parameters.extend([const { DataType::Utf8 }; 4]);
        vec![ArrowFunctionSignature::exact(parameters, DataType::Utf8)]
    }

    fn invoke(_: &(), input: RecordBatch) -> ScalarResult {
        let payload = column::<StringArray>(&input, 0)?;
        let parsed = column::<BooleanArray>(&input, 1)?;
        let mut parsers = ParserArguments::new(&input, 2)?;
        let mut selection = ProjectionArguments::new(&input, 5)?;
        strings(input.num_rows(), |row| {
            if input.columns().iter().any(|column| column.is_null(row)) {
                return Ok(None);
            }
            let selection = selection.at(row)?;
            let bytes = payload.value(row);
            let result = if parsed.value(row) {
                let data = CachedFields::parse(bytes, true)?;
                selection.select(|name, pointer| {
                    let Some(fields) = &data else {
                        return Ok(None);
                    };
                    let value = match (fields, pointer) {
                        (_, Some(path)) => fields.at_path(path)?,
                        (CachedFields::Object(fields), None) => {
                            fields.get(name).map(|raw| raw.get())
                        }
                        (CachedFields::Array(_), None) => None,
                    };
                    Ok(value.map(SelectedValue::Cached))
                })?
            } else {
                selection.project_record(parsers.at(row)?, bytes)?
            };
            Ok(Some(result.to_string()))
        })
    }
}

fn text_records(
    state: &ReaderCache,
    input: &RecordBatch,
    mut read: impl FnMut(&mut SourceReader, RecordRange, usize, u64) -> io::Result<String>,
) -> ScalarResult {
    nullable_text_records(state, input, |reader, range, row, generation| {
        read(reader, range, row, generation).map(Some)
    })
}

fn nullable_text_records(
    state: &ReaderCache,
    input: &RecordBatch,
    read: impl FnMut(&mut SourceReader, RecordRange, usize, u64) -> io::Result<Option<String>>,
) -> ScalarResult {
    let mut total_bytes = 0;
    let mut result = StringBuilder::new();
    visit_records(state, input, read, |value| {
        if let Some(raw) = value.flatten() {
            total_bytes += raw.len();
            if total_bytes > MAX_BATCH_BYTES {
                return Err("Log excerpts exceeded the query batch byte budget; narrow the record or source range.".into());
            }
            result.append_value(raw);
        } else {
            result.append_null();
        }
        Ok(())
    })?;
    Ok(Arc::new(result.finish()))
}

fn visit_records<T>(
    state: &ReaderCache,
    input: &RecordBatch,
    mut read: impl FnMut(&mut SourceReader, RecordRange, usize, u64) -> io::Result<T>,
    mut visit: impl FnMut(Option<T>) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let generation = READ_GENERATION.load(Ordering::Relaxed);
    let paths = column::<StringArray>(input, 0)?;
    let sizes = column::<Int64Array>(input, 1)?;
    let compressed = column::<BooleanArray>(input, 2)?;
    let modified = column::<Int64Array>(input, 3)?;
    let offsets = column::<Int64Array>(input, 4)?;
    let lengths = column::<Int64Array>(input, 5)?;
    let caps = column::<Int64Array>(input, 6)?;
    let digests = column::<StringArray>(input, 7)?;
    let identities = column::<StringArray>(input, 8)?;
    let mut cache = state
        .lock()
        .map_err(|_| io::Error::other("source reader cache was poisoned"))?;
    let mut previous = None;
    let mut checked_files = Vec::new();
    let mut used_files = Vec::new();
    let thread_id = thread::current().id();
    for row in 0..input.num_rows() {
        check_interrupted(generation)?;
        if input
            .columns()
            .iter()
            .enumerate()
            .any(|(index, column)| index != 3 && column.is_null(row))
            || sizes.value(row) < 0
        {
            visit(None)?;
            continue;
        }
        let rev = Revision {
            path: paths.value(row),
            size: sizes.value(row) as u64,
            mtime: (!modified.is_null(row)).then(|| modified.value(row)),
            compressed: compressed.value(row),
            sha256: digests.value(row),
            identity: identities.value(row),
        };
        let offset = offsets.value(row);
        let length = lengths.value(row);
        if !rev.compressed && (offset as u64).saturating_add(length as u64) > rev.size {
            visit(None)?;
            continue;
        }
        if previous != Some(rev) {
            let position = checked_files
                .iter()
                .position(|(revision, _)| *revision == rev);
            let snapshot = match position {
                Some(index) => &checked_files[index].1,
                None => {
                    let candidate = FileSnapshot::at_path(Path::new(rev.path))
                        .ok()
                        .filter(|snapshot| snapshot.size == rev.size);
                    checked_files.push((rev, candidate));
                    &checked_files.last().expect("checked source recorded").1
                }
            };
            let mut entry = cache
                .iter()
                .position(|entry| entry.revision() == rev && entry.thread == thread_id)
                .and_then(|i| cache.remove(i))
                .unwrap_or_else(|| CacheEntry::new(rev, thread_id));
            // Workers keep separate read-ahead windows and share verification
            // when a reader already authenticated the same strong file generation.
            let verified = snapshot.as_ref().is_some_and(|observed| {
                observed.identity.is_some()
                    && cache.iter().any(|entry| {
                        entry.revision() == rev
                            && entry.observed.as_ref() == Some(observed)
                            && entry.reader.is_some()
                    })
            });
            match entry.resolve(snapshot.as_ref(), verified, position.is_some(), generation) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    return Err(error.into());
                }
                Err(_) => {
                    entry.reader = None;
                    entry.observed = None;
                }
            }
            if entry.reader.is_some() && !used_files.contains(&rev) {
                used_files.push(rev);
            }
            if cache.len() >= MAX_READERS {
                cache.pop_back();
            }
            cache.push_front(entry);
            previous = Some(rev);
        }
        let entry = cache.front_mut().expect("selected source is cached");
        let record = entry.reader.as_mut().map(|reader| {
            let range = RecordRange::new(offset, length, caps.value(row))?;
            read(reader, range, row, generation)
        });
        match record {
            Some(Ok(value)) => visit(Some(value))?,
            Some(Err(error)) => {
                entry.reader = None;
                entry.observed = None;
                if error.kind() == io::ErrorKind::Interrupted {
                    return Err(error.into());
                }
                visit(None)?;
            }
            None => visit(None)?,
        }
    }
    for (revision, snapshot) in checked_files {
        if used_files.contains(&revision)
            && FileSnapshot::at_path(Path::new(revision.path)).ok() != snapshot
        {
            return Err(
                "Original source changed during the query. Retry against a stable source.".into(),
            );
        }
    }
    Ok(())
}

fn column<T: Array + 'static>(input: &RecordBatch, index: usize) -> Result<&T> {
    input
        .column(index)
        .as_any()
        .downcast_ref()
        .ok_or_else(|| anyhow!("Unexpected scalar argument type at index {index}"))
}

struct ParsedFields;

impl VArrowScalar for ParsedFields {
    type State = ();

    fn signatures() -> Vec<ArrowFunctionSignature> {
        vec![ArrowFunctionSignature::exact(
            vec![
                DataType::Utf8,
                DataType::Utf8,
                DataType::Utf8,
                DataType::Utf8,
                DataType::Boolean,
            ],
            DataType::Utf8,
        )]
    }

    fn invoke(_: &(), input: RecordBatch) -> ScalarResult {
        let raw = column::<StringArray>(&input, 0)?;
        let mut parsers = ParserArguments::new(&input, 1)?;
        let unreadable = column::<BooleanArray>(&input, 4)?;
        strings(input.num_rows(), |row| {
            if input.columns().iter().any(|column| column.is_null(row)) {
                return Ok(None);
            }
            Ok(Some(
                parsers
                    .at(row)?
                    .fields(raw.value(row), unreadable.value(row))?,
            ))
        })
    }
}

struct Normalized;

impl VArrowScalar for Normalized {
    type State = ();

    fn signatures() -> Vec<ArrowFunctionSignature> {
        vec![ArrowFunctionSignature::exact(
            vec![DataType::Utf8, DataType::Utf8],
            DataType::Utf8,
        )]
    }

    fn invoke(_: &(), input: RecordBatch) -> ScalarResult {
        let raw = column::<StringArray>(&input, 0)?;
        let options = column::<StringArray>(&input, 1)?;
        let mut current = None;
        let mut parser = None;
        strings(input.num_rows(), |row| {
            if raw.is_null(row) || options.is_null(row) {
                return Ok(None);
            }
            let opts = options.value(row);
            if current != Some(opts) {
                parser = Some(ReferenceParser::new(opts, "text", "")?);
                current = Some(opts);
            }
            Ok(Some(
                parser
                    .as_ref()
                    .expect("parser loaded")
                    .normalize(raw.value(row)),
            ))
        })
    }
}

fn strings(rows: usize, mut value_at: impl FnMut(usize) -> Result<Option<String>>) -> ScalarResult {
    let generation = READ_GENERATION.load(Ordering::Relaxed);
    let mut result = StringBuilder::new();
    let mut bytes = 0;
    for row in 0..rows {
        check_interrupted(generation)?;
        match value_at(row)? {
            Some(value) => {
                bytes += value.len();
                if bytes > MAX_BATCH_BYTES {
                    return Err("Parsed text exceeded the query batch byte budget; narrow the record or source range.".into());
                }
                result.append_value(value);
            }
            None => result.append_null(),
        }
    }
    Ok(Arc::new(result.finish()))
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Write};

    use anyhow::Context;
    use duckdb::{AccessMode, Config, params};
    use flate2::{Compression, write::GzEncoder};

    use super::*;

    #[test]
    fn a_read_only_catalog_can_resolve_records_from_a_clone() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let database = folder.path().join("logs.duckdb");
        Connection::open(&database)?.execute_batch("CREATE TABLE records (id BIGINT)")?;
        let config = Config::default()
            .access_mode(AccessMode::ReadOnly)?
            .enable_external_access(false)?;
        let conn = Connection::open_with_flags(&database, config)?;
        register(&conn)?;
        let source = folder.path().join("evidence.log");
        let original = b"first\r\nsecond\nthird\n";
        fs::write(&source, original)?;
        let source = source.canonicalize()?;
        let path = source.to_str().context("source path is UTF-8")?;
        let file = File::open(&source)?;
        let metadata = file.metadata()?;
        let identity = file_identity(&file)?.unwrap_or_default();
        let mtime = modified_unix_ns(&metadata).context("source modification time")?;
        let size = metadata.len() as i64;
        let digest = format!("{:x}", Sha256::digest(original));
        let sql = "SELECT lia_reference_raw(?, ?, false, ?, ?, ?, 1024::BIGINT, ?, ?)";
        let reader = conn.try_clone()?;
        let lookup = |offset: i64, identity: &str| -> Result<Option<String>> {
            Ok(reader.query_row(
                sql,
                params![path, size, mtime, offset, 7_i64, digest, identity],
                |r| r.get(0),
            )?)
        };
        assert_eq!(lookup(0, &identity)?.as_deref(), Some("first"));
        assert_eq!(lookup(7, &identity)?.as_deref(), Some("second"));
        assert_eq!(lookup(7, "")?.as_deref(), Some("second"));

        let touched = metadata.modified()? + std::time::Duration::from_secs(2);
        fs::OpenOptions::new()
            .write(true)
            .open(&source)?
            .set_times(fs::FileTimes::new().set_modified(touched))?;
        assert_eq!(lookup(0, &identity)?.as_deref(), Some("first"));
        assert_eq!(lookup(7, &identity)?.as_deref(), Some("second"));

        // A replacement can preserve byte length and mtime, e.g. a log copy
        // restored by a backup tool. Cached offsets must still be fenced
        // by the verified file generation.
        let replacement_path = folder.path().join("replacement.log");
        fs::write(&replacement_path, b"other\r\nsecond\nthird\n")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&replacement_path)?
            .set_times(fs::FileTimes::new().set_modified(metadata.modified()?))?;
        fs::rename(&replacement_path, &source)?;
        assert_eq!(metadata.modified()?, source.metadata()?.modified()?);
        assert_eq!(metadata.len(), source.metadata()?.len());
        assert_eq!(lookup(0, &identity)?, None);
        assert_eq!(lookup(7, &identity)?, None);
        assert_eq!(lookup(0, "")?, None);

        fs::remove_file(&source)?;
        assert_eq!(lookup(0, &identity)?, None);
        Ok(())
    }

    #[test]
    fn previews_and_literals_preserve_duckdb_matching() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("wide.log");
        let mut raw = "🪵".as_bytes().to_vec();
        raw.resize(READ_CHUNK - 1, b'x');
        raw.extend_from_slice("İKeNd 인증İΣǅ𐐀\r\n".as_bytes());
        fs::write(&source, &raw)?;
        let source = source.canonicalize()?;
        let path = source.to_str().context("source path is UTF-8")?;
        let file = File::open(&source)?;
        let metadata = file.metadata()?;
        let identity = file_identity(&file)?.unwrap_or_default();
        let digest = format!("{:x}", Sha256::digest(&raw));
        let mtime = modified_unix_ns(&metadata).context("source modification time")?;
        let size = metadata.len() as i64;

        let conn = Connection::open_in_memory()?;
        register(&conn)?;
        let preview: String = conn.query_row(
            "SELECT lia_reference_preview(?, ?, false, ?, 0, ?, ?, ?, ?, 3)",
            params![path, size, mtime, size, size, digest, identity],
            |row| row.get(0),
        )?;
        assert_eq!(preview, "🪵xx");

        let sql = "SELECT lia_reference_contains(?, ?, false, ?, 0, ?, ?, ?, ?, ?)";
        for needle in [
            "XikEnd",
            "인증iσǆ𐐨",
            "인증İς",
            "END 인증",
            "\r",
            "\n",
            "xikendx",
        ] {
            let matched: bool = conn.query_row(
                sql,
                params![path, size, mtime, size, size, digest, identity, needle],
                |row| row.get(0),
            )?;
            let duckdb: bool = conn.query_row(
                "SELECT contains(lower(?), lower(?))",
                params![decode_message(&raw, false).as_ref(), needle],
                |row| row.get(0),
            )?;
            assert_eq!(matched, duckdb, "needle {needle:?}");
        }
        let capped: bool = conn.query_row(
            sql,
            params![
                path,
                size,
                mtime,
                size,
                READ_CHUNK as i64,
                digest,
                identity,
                "ikend"
            ],
            |row| row.get(0),
        )?;
        assert!(!capped);

        let message = decode_message(&raw, false);
        let digest_matches: bool = conn.query_row(
            "SELECT lia_reference_exact_sha256(?, ?, false, ?, 0, ?, ?, ?, ?) = sha256(?)",
            params![
                path,
                size,
                mtime,
                size,
                size,
                digest,
                identity,
                message.as_ref()
            ],
            |row| row.get(0),
        )?;
        assert!(digest_matches);
        let digest_matches: bool = conn.query_row(
            "SELECT lia_reference_normalized_sha256(?, ?, false, ?, 0, ?, ?, ?, ?, '{}')
                = sha256(lia_reference_normalize(?, '{}'))",
            params![
                path,
                size,
                mtime,
                size,
                size,
                digest,
                identity,
                message.as_ref()
            ],
            |row| row.get(0),
        )?;
        assert!(digest_matches);
        Ok(())
    }

    #[test]
    fn pattern_matching_folds_reference_and_cache_into_the_same_versioned_group() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        register(&conn)?;
        for (pattern, text) in [
            (r"\w+", "인증User_1"),
            (r"[\w]+", "인증User_1"),
            (r"\d+", "٣４5"),
            (r"[\D]+", "٣４5"),
            (r"\s+", "\u{000B} "),
            (r"\S+", " \u{000B}"),
            (r"\bUser", "인증User_1"),
            (r"\B인증", "인증User_1"),
            (r"\b인증", "인증User_1"),
            (r".+", "인증했습니다"),
            (r"\\w+", r"\ww"),
        ] {
            let actual = grouping_pattern(pattern)?
                .find(text)
                .map(|matched| matched.as_str());
            let native: String = conn.query_row(
                "SELECT regexp_extract(?, ?, 0)",
                params![text, pattern],
                |row| row.get(0),
            )?;
            assert_eq!(actual.unwrap_or_default(), native, "pattern {pattern:?}");
        }

        let folder = tempfile::tempdir()?;
        let path = folder.path().join("text.log");
        let text = "접두사 인증했습니다";
        fs::write(&path, text)?;
        let path = path.canonicalize()?;
        let file = File::open(&path)?;
        let metadata = file.metadata()?;
        let path = path.to_str().context("source path is UTF-8")?;
        let mtime = modified_unix_ns(&metadata).context("source modification time")?;
        let size = metadata.len() as i64;
        let identity = file_identity(&file)?.unwrap_or_default();
        let digest = format!("{:x}", Sha256::digest(text));

        let arguments = params![
            path, size, mtime, size, size, digest, identity, "인증.*", text, "인증.*"
        ];
        let matched: bool = conn.query_row(
            "SELECT lia_reference_pattern_sha256(?, ?, false, ?, 0, ?, ?, ?, ?, ?)
                    = lia_pattern_sha256(?, ?)",
            arguments,
            |row| row.get(0),
        )?;
        assert!(matched);
        let preview: Option<String> = conn.query_row(
            "SELECT lia_reference_pattern_preview(?, ?, false, ?, 0, ?, ?, ?, ?, ?, 3)",
            params![path, size, mtime, size, size, digest, identity, "인증.*"],
            |row| row.get(0),
        )?;
        assert_eq!(preview.as_deref(), Some("인증했"));

        let no_match: Option<String> = conn.query_row(
            "SELECT lia_reference_pattern_sha256(?, ?, false, ?, 0, ?, ?, ?, ?, ?)",
            params![path, size, mtime, size, size, digest, identity, "실패"],
            |row| row.get(0),
        )?;
        assert_eq!(no_match.as_deref(), Some(""));
        Ok(())
    }

    #[test]
    fn gzip_supports_boundary_overlap_and_forward_and_backward_ranges() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("evidence.log.gz");
        let mut file = GzEncoder::new(File::create(&source)?, Compression::fast());
        let start = READ_AHEAD - 3;
        file.write_all(&vec![b'a'; start])?;
        file.write_all(b"middle\r\nlast\n")?;
        file.finish()?;

        let mut reader = SourceReader::open(&source.canonicalize()?, true)?;
        assert_eq!(reader.read_record(0, start as i64, 3)?, "aaa");
        assert_eq!(reader.read_record(start as i64, 8, 8)?, "middle");
        assert_eq!(reader.read_record(start as i64 + 8, 5, 5)?, "last");
        assert_eq!(reader.read_record(1, 3, 3)?, "aaa");
        let stale = READ_GENERATION.load(Ordering::Relaxed).wrapping_sub(1);
        let error = reader
            .read_record_at_generation(start as i64, 8, 8, stale)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        Ok(())
    }

    #[test]
    fn gzip_cached_window_serves_nearby_records_in_reverse_order() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("reverse.log.gz");
        let mut file = GzEncoder::new(File::create(&source)?, Compression::fast());
        let earlier = READ_AHEAD * 3 + 128;
        file.write_all(&vec![b'x'; earlier])?;
        file.write_all(b"earlier\r\nlater\r\n")?;
        file.write_all(&vec![b'x'; READ_AHEAD * 2])?;
        file.finish()?;

        let mut reader = SourceReader::open(&source.canonicalize()?, true)?;
        assert_eq!(reader.read_record(earlier as i64 + 9, 7, 7)?, "later");
        let decoded = reader.offset;
        assert_eq!(reader.read_record(earlier as i64, 9, 9)?, "earlier");
        assert_eq!(
            reader.offset, decoded,
            "the earlier record should be cached"
        );
        Ok(())
    }
}
