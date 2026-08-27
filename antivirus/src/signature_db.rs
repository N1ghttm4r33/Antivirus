use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::ffi::OsStringExt;
use std::sync::Arc;

use bloomfilter::Bloom;
use memmap2::Mmap;
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub enum HashAlg {
    MD5,
    SHA1,
    SHA256,
}

#[derive(Debug, Clone)]
pub struct HashSignature {
    pub name: String,
    pub size: Option<u64>,
}

#[derive(Hash, Eq, PartialEq)]
pub enum SignatureKey {
    MD5([u8; 16]),
    SHA1([u8; 20]),
    SHA256([u8; 32]),
}

#[derive(Debug, Clone)]
pub enum ScanVerdict {
    Clean,
    Malware { name: String, source: &'static str },
}

pub struct ScanContext {
    pub md5: Option<[u8; 16]>,
    pub sha1: Option<[u8; 20]>,
    pub sha256: Option<[u8; 32]>,
    pub size: u64,
}

pub struct HashPaths {
    pub main_hdb: String,
    pub main_mdb: String,
    pub main_hsb: String,
    pub daily_hdb: String,
    pub daily_mdb: String,
    pub daily_hsb: String,
}

pub struct HashSignatureDB {
    pub md5_maps: Vec<Arc<Mmap>>,
    pub sha1_maps: Vec<Arc<Mmap>>,
    pub bloom_md5: Bloom<[u8; 16]>,
    pub bloom_sha1: Bloom<[u8; 20]>,
    pub md5_index: RwLock<HashMap<[u8; 16], (usize, usize)>>,
    pub sha1_index: RwLock<HashMap<[u8; 20], (usize, usize)>>,
}

#[inline]
pub fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn parse_hex_bytes<const N: usize>(buf: &[u8]) -> Option<[u8; N]> {
    if buf.len() != N * 2 {
        return None;
    }

    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_val(buf[i * 2])?;
        let lo = hex_val(buf[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub fn open_file_from_u8_array_unix(array: &[u8; 256]) -> std::io::Result<File> {
    let len = array.iter().position(|&b| b == 0).unwrap_or(array.len());
    let os_string = OsString::from_vec(array[..len].to_vec());
    File::open(os_string)
}

fn read_line<'a>(mmap: &'a Mmap, offset: usize) -> &'a [u8] {
    let data = &mmap[..];
    let mut end = offset;

    while end < data.len() && data[end] != b'\n' {
        end += 1;
    }

    &data[offset..end]
}

impl HashSignatureDB {
    pub fn load(paths: &HashPaths) -> anyhow::Result<Arc<Self>> {
        let mut md5_maps = Vec::new();
        let mut sha1_maps = Vec::new();

        for p in [&paths.main_hdb, &paths.main_mdb, &paths.daily_hdb, &paths.daily_mdb] {
            let f = File::open(p)?;
            md5_maps.push(Arc::new(unsafe { Mmap::map(&f)? }));
        }

        for p in [&paths.main_hsb, &paths.daily_hsb] {
            let f = File::open(p)?;
            sha1_maps.push(Arc::new(unsafe { Mmap::map(&f)? }));
        }

        let mut bloom_md5 = Bloom::new_for_fp_rate_with_seed(3_000_000, 0.01, &[0u8; 32]).unwrap();
        let mut bloom_sha1 = Bloom::new_for_fp_rate_with_seed(1_500_000, 0.01, &[0u8; 32]).unwrap();

        for mmap in &md5_maps {
            Self::build_bloom_md5(mmap, &mut bloom_md5);
        }

        for mmap in &sha1_maps {
            Self::build_bloom_sha1(mmap, &mut bloom_sha1);
        }

        Ok(Arc::new(Self {
            md5_maps,
            sha1_maps,
            bloom_md5,
            bloom_sha1,
            md5_index: RwLock::new(HashMap::new()),
            sha1_index: RwLock::new(HashMap::new()),
        }))
    }

    fn build_bloom_md5(mmap: &Mmap, bloom: &mut Bloom<[u8; 16]>) {
        let data = &mmap[..];
        let mut start = 0;

        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                start = i + 1;

                if line.len() < 32 || line[0] == b'#' {
                    continue;
                }

                if let Some(hash) = parse_hex_bytes::<16>(&line[..32]) {
                    bloom.set(&hash);
                }
            }
        }
    }

    fn build_bloom_sha1(mmap: &Mmap, bloom: &mut Bloom<[u8; 20]>) {
        let data = &mmap[..];
        let mut start = 0;

        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                start = i + 1;

                if line.len() < 40 || line[0] == b'#' {
                    continue;
                }

                if let Some(hash) = parse_hex_bytes::<20>(&line[..40]) {
                    bloom.set(&hash);
                }
            }
        }
    }

    async fn lookup_md5(&self, hash: &[u8; 16]) -> Option<&[u8]> {
        if let Some(&(map_id, off)) = self.md5_index.read().await.get(hash) {
            return Some(read_line(&self.md5_maps[map_id], off));
        }

        for (i, mmap) in self.md5_maps.iter().enumerate() {
            if let Some(off) = Self::scan_mmap_md5(mmap, hash) {
                self.md5_index.write().await.insert(*hash, (i, off));
                return Some(read_line(mmap, off));
            }
        }

        None
    }

    async fn lookup_sha1(&self, hash: &[u8; 20]) -> Option<&[u8]> {
        if let Some(&(map_id, off)) = self.sha1_index.read().await.get(hash) {
            return Some(read_line(&self.sha1_maps[map_id], off));
        }

        for (i, mmap) in self.sha1_maps.iter().enumerate() {
            if let Some(off) = Self::scan_mmap_sha1(mmap, hash) {
                self.sha1_index.write().await.insert(*hash, (i, off));
                return Some(read_line(mmap, off));
            }
        }

        None
    }

    fn scan_mmap_md5(mmap: &Mmap, hash: &[u8; 16]) -> Option<usize> {
        let hex = hex::encode(hash);
        let needle = hex.as_bytes();
        let data = &mmap[..];

        let mut start = 0;
        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                let off = start;
                start = i + 1;

                if line.len() >= 32 && &line[..32] == needle {
                    return Some(off);
                }
            }
        }
        None
    }

    fn scan_mmap_sha1(mmap: &Mmap, hash: &[u8; 20]) -> Option<usize> {
        let hex = hex::encode(hash);
        let needle = hex.as_bytes();
        let data = &mmap[..];

        let mut start = 0;
        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                let off = start;
                start = i + 1;

                if line.len() >= 32 && &line[..32] == needle {
                    return Some(off);
                }
            }
        }
        None
    }

    pub async fn scan(&self, ctx: &ScanContext) -> Option<ScanVerdict> {
        if let Some(md5) = ctx.md5 {
            if self.bloom_md5.check(&md5) {
                if let Some(line) = self.lookup_md5(&md5).await {
                    return Some(ScanVerdict::Malware {
                        name: Self::extract_name(line),
                        source: "clamav-md5",
                    });
                }
            }
        }

        if let Some(sha1) = ctx.sha1 {
            if self.bloom_sha1.check(&sha1) {
                if let Some(line) = self.lookup_sha1(&sha1).await {
                    return Some(ScanVerdict::Malware {
                        name: Self::extract_name(line),
                        source: "clamav-sha1",
                    });
                }
            }
        }

        None
    }

    fn extract_name(line: &[u8]) -> String {
        let mut parts = line.split(|&b| b == b':');
        parts.next();
        parts.next();
        parts.next()
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_else(|| "unknown".into())
    }
}
