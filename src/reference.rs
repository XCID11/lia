use std::{
    collections::VecDeque,
    fs::{File, Metadata},
    io::{self, BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, ThreadId},
    time::UNIX_EPOCH,
};

use anyhow::{Result, anyhow};
use duckdb::{
    Connection,
    arrow::{
        array::{
            Array, BooleanArray, BooleanBuilder, Int64Array, RecordBatch, StringArray,
            StringBuilder,
        },
        datatypes::DataType,
    },
    vscalar::{ArrowFunctionSignature, VArrowScalar},
};
use flate2::bufread::MultiGzDecoder;
use sha2::{Digest, Sha256};

use crate::ingest::{ReferenceParser, decode_message};

const READ_AHEAD: usize = 2 * 1024 * 1024;
const READ_CHUNK: usize = 128 * 1024;
const MAX_RECORD_BYTES: i64 = 16 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_PREVIEW_CHARS: i64 = 16 * 1024;
const MAX_READERS: usize = 8;
static READ_GENERATION: AtomicU64 = AtomicU64::new(0);

type ScalarResult = Result<Arc<dyn Array>, Box<dyn std::error::Error>>;
type GzipDecoder = MultiGzDecoder<BufReader<File>>;
type ReaderCache = Arc<Mutex<VecDeque<CacheEntry>>>;

pub(crate) fn register(conn: &Connection) -> Result<()> {
    let cache = ReaderCache::default();
    conn.register_scalar_function_with_state::<RawRecord>("lia_reference_raw", &cache)?;
    conn.register_scalar_function_with_state::<Preview>("lia_reference_preview", &cache)?;
    conn.register_scalar_function_with_state::<Contains>("lia_reference_contains", &cache)?;
    conn.register_scalar_function_with_state::<ExactDigest>("lia_reference_exact_sha256", &cache)?;
    conn.register_scalar_function_with_state::<NormalizedDigest>(
        "lia_reference_normalized_sha256",
        &cache,
    )?;
    conn.register_scalar_function::<ParsedFields>("lia_reference_fields")?;
    conn.register_scalar_function::<Normalized>("lia_reference_normalize")?;
    Ok(())
}

pub(crate) fn interrupt() {
    READ_GENERATION.fetch_add(1, Ordering::Relaxed);
}

fn check_interrupted(generation: u64) -> io::Result<()> {
    if generation != READ_GENERATION.load(Ordering::Relaxed) {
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
            self.seek_to(offset, generation)?;
            self.window_len = 0;
        }
        self.window_start = offset;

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
        if count > self.window_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short original record",
            ));
        }
        Ok(visit(&self.window[..count]))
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
    thread: Option<ThreadId>,
    observed: Option<FileSnapshot>,
    reader: Option<SourceReader>,
}

impl CacheEntry {
    fn new(revision: Revision<'_>, thread: Option<ThreadId>) -> Self {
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

fn range_signature(extra: Option<DataType>, result: DataType) -> Vec<ArrowFunctionSignature> {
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
        let mut previous = None;
        let mut compiled = None;
        let mut result = BooleanBuilder::new();
        visit_records(
            state,
            &input,
            |reader, range, row, generation| {
                let needle = terms.value(row);
                if previous != Some(needle) {
                    compiled = Some(AsciiNeedle::new(needle)?);
                    previous = Some(needle);
                }
                reader.contains_ascii(range, compiled.as_ref().expect("needle loaded"), generation)
            },
            |value| {
                result.append_option(value);
                Ok(())
            },
        )?;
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

fn text_records(
    state: &ReaderCache,
    input: &RecordBatch,
    read: impl FnMut(&mut SourceReader, RecordRange, usize, u64) -> io::Result<String>,
) -> ScalarResult {
    let mut total_bytes = 0;
    let mut result = StringBuilder::new();
    visit_records(state, input, read, |value| {
        if let Some(raw) = value {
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
            let owner = rev.compressed.then_some(thread_id);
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
                .position(|entry| entry.revision() == rev && entry.thread == owner)
                .and_then(|i| cache.remove(i))
                .unwrap_or_else(|| CacheEntry::new(rev, owner));
            // Gzip has independent reader positions per worker. Another reader
            // already authenticated the same strong file generation and hash.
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
        let formats = column::<StringArray>(&input, 1)?;
        let options = column::<StringArray>(&input, 2)?;
        let headers = column::<StringArray>(&input, 3)?;
        let unreadable = column::<BooleanArray>(&input, 4)?;
        let mut current = None;
        let mut parser = None;
        strings(input.num_rows(), |row| {
            if input.columns().iter().any(|column| column.is_null(row)) {
                return Ok(None);
            }
            let source = (options.value(row), formats.value(row), headers.value(row));
            if current != Some(source) {
                parser = Some(ReferenceParser::new(source.0, source.1, source.2)?);
                current = Some(source);
            }
            Ok(Some(
                parser
                    .as_ref()
                    .expect("parser loaded")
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
    fn previews_and_ascii_literals_respect_unicode_and_record_boundaries() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let source = folder.path().join("wide.log");
        let mut raw = "🪵".as_bytes().to_vec();
        raw.resize(READ_CHUNK - 1, b'x');
        raw.extend_from_slice("İKeNd\r\n".as_bytes());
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
        for needle in ["XikEnd", "\r", "\n", "xikendx"] {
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
}
