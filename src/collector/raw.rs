//! What one look at the kernel yields, before any rate is formed.
// See #97

use crate::health::Reason;

/// CPU ticks of one core: user, nice, system, idle.
pub type Ticks = [u64; 4];
pub const IDLE: usize = 3;
/// Values of the semantic-convention attribute `cpu.mode`, in the order of [`Ticks`].
pub const MODES: [&str; 4] = ["user", "nice", "system", "idle"];

/// Two byte counters of one interface or disk: received and sent, or read and written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    /// Stable while the device exists.
    pub id: u64,
    pub bytes: [u64; 2],
}

/// Most interfaces, and most disks, followed at a time.
pub const DEVICES: usize = 256;
/// Most cores followed; the reading's own limit is higher.
pub const CORES: usize = 1024;

/// Time in seconds since boot: `at` runs on during sleep, `awake` stands still.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Clock {
    pub at: f64,
    pub awake: f64,
}

/// One look. The vectors are reused; each is meaningful only when its state is `Ok`.
#[derive(Debug)]
pub struct Raw {
    pub clock: Clock,
    pub cpu: Result<(), Reason>,
    pub ticks: Vec<Ticks>,
    pub net: Result<(), Reason>,
    pub nics: Vec<Pair>,
    pub io: Result<(), Reason>,
    pub disks: Vec<Pair>,
    /// Total and available bytes.
    pub memory: Result<[u64; 2], Reason>,
    pub load: Result<[f64; 3], Reason>,
    /// Used and free bytes of the main volume.
    pub volume: Result<[u64; 2], Reason>,
    pub uptime: Result<f64, Reason>,
    /// Percent.
    pub gpu: Result<f64, Reason>,
}

impl Default for Raw {
    fn default() -> Self {
        let none = Reason::Unsupported;
        Raw {
            clock: Clock::default(),
            cpu: Err(none),
            ticks: Vec::new(),
            net: Err(none),
            nics: Vec::new(),
            io: Err(none),
            disks: Vec::new(),
            memory: Err(none),
            load: Err(none),
            volume: Err(none),
            uptime: Err(none),
            gpu: Err(none),
        }
    }
}
