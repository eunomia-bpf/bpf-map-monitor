//! Public commands and flags shared by the terminal and shell entry points.
use super::*;

const KEY_WALK_DESCRIPTION: &str =
    "List distinct keys from a hash, LRU hash, per-CPU hash variant or hash of maps.";

pub(super) fn commands() -> Command {
    Command::new("bpf-map-monitor")
        .about("Monitor visible Linux BPF maps. Run bpf-map-monitor without arguments in a terminal to open the live inventory.")
        .version(env!("CARGO_PKG_VERSION"))
        .subcommand_required(true).arg_required_else_help(true)
        .subcommand(maps())
        .subcommand(list())
        .subcommand(read())
        .subcommand(keys())
        .subcommand(access())
        .subcommand(stats())
        .subcommand(diff())
        .subcommand(relations())
        .subcommand(watch())
        .subcommand(trace())
        .subcommand(ui())
        .subcommand(report())
}

pub(super) fn maps() -> Command {
    Command::new("maps")
        .about("Browse Linux BPF maps and measure selected live maps.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(maps_monitor())
        .subcommand(maps_holders())
        .subcommand(maps_sources())
        .subcommand(maps_trace())
        .subcommand(maps_stats())
        .subcommand(maps_operations())
        .subcommand(maps_record())
        .subcommand(maps_history())
        .subcommand(maps_keys())
        .subcommand(maps_sample_key())
        .subcommand(maps_count_keys())
        .subcommand(maps_access())
        .subcommand(maps_occupancy())
        .subcommand(maps_explore())
        .subcommand(maps_capture())
        .subcommand(maps_list())
        .subcommand(maps_inspect())
        .subcommand(maps_compare())
        .subcommand(maps_source())
}

fn pin_directory() -> Arg {
    Arg::new("pin_dir")
        .long("pin-dir")
        .value_name("DIR")
        .help("find map names by resolving pins in this bpffs directory during live collection")
}

pub(super) fn maps_monitor() -> Command {
    Command::new("monitor")
        .about("Monitor visible Linux maps or replay saved samples in the terminal")
        .arg(pin_directory().conflicts_with("files"))
        .arg(Arg::new("files").help("saved observations or a terminal session; omit to sample local Linux").num_args(0..))
        .arg(Arg::new("interval").long("interval").help("wait between live reads (default 5 seconds)").value_name("SECONDS").value_parser(interval).default_value("5.0"))
        .arg(Arg::new("pin").long("pin").help("also read a known map pin on the local machine").value_name("PATH"))
        .arg(Arg::new("once").long("once").help("print the current inventory and exit").action(ArgAction::SetTrue))
        .arg(Arg::new("name").long("name").help("search by name, type or ID; type:TYPE matches a reported type exactly").default_value(""))
        .arg(Arg::new("sort").long("sort").help("order inventory rows; programs and capacity rank largest first, capacity within its unit").value_parser(["id", "name", "type", "programs", "capacity"]))
        .arg(Arg::new("reverse").long("reverse").help("reverse the chosen sort; ties keep ID order and unknown values stay last").action(ArgAction::SetTrue))
        .arg(Arg::new("include_history").long("include-history").help("include prior objects and sample changes in the inventory (JSON already retains this history)").action(ArgAction::SetTrue))
        .arg(Arg::new("json").long("json").help("print a single inventory as JSON").action(ArgAction::SetTrue))
        .arg(Arg::new("backend").long("backend").help("live inventory source: native libbpf (default) or bpftool").value_parser(["auto", "bpftool", "native"]))
}

pub(super) fn maps_holders() -> Command {
    Command::new("holders")
        .about("Find processes holding a map FD or maps held by a PID")
        .arg(
            Arg::new("pid")
                .long("pid")
                .help("scan this process or filter a saved scan by PID")
                .value_parser(pid),
        )
        .arg(
            Arg::new("map")
                .long("map")
                .help("look for this map ID in visible process FD tables")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("all")
                .long("all")
                .help("scan visible process FD tables on this Linux host")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("query a previously saved FD scan")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("out")
                .long("out")
                .help("save the new FD scan")
                .value_name("NEW_FILE"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("print process identity, source window and coverage as JSON")
                .action(ArgAction::SetTrue),
        )
        .group(ArgGroup::new("or_pid_map_all").args(["pid", "map", "all"]))
}

pub(super) fn maps_sources() -> Command {
    Command::new("sources")
        .about("Compare what each observation source can see or miss")
        .arg(
            Arg::new("json")
                .long("json")
                .help("print the source descriptions as JSON")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_trace() -> Command {
    Command::new("trace")
        .about("Record requests or inner-map publications on one live map")
        .arg(Arg::new("source").long("source").help("record userspace requests (default) or the objects exchanged in an outer array slot").value_parser(["syscalls", "slot-publications"]).default_value("syscalls"))
        .arg(Arg::new("slot").long("slot").help("array slot to watch with --source slot-publications (default 0)").value_name("INDEX").value_parser(integer))
        .arg(Arg::new("id").help("selected map ID on this Linux node").value_name("ID").value_parser(object_id).required(true))
        .arg(Arg::new("duration").long("duration").help("window of 1 to 300 seconds after READY (default 30)").value_name("SECONDS").value_parser(record_duration).default_value("30"))
        .arg(Arg::new("out").long("out").help("stream to a new JSON Lines file").value_name("NEW_FILE"))
        .arg(Arg::new("key_bytes").long("key-bytes").help("include up to N key bytes when available, 0 to 16 (default 0)").value_name("N").value_parser(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16"]).default_value("0"))
}

pub(super) fn maps_stats() -> Command {
    Command::new("stats")
        .about("Count covered map operations and syscall results at source")
        .arg(Arg::new("source").long("source").help("count qualified userspace requests or ordinary hash backend returns across callers").value_parser(["syscalls", "hash-endpoints"]).default_value("syscalls"))
        .arg(Arg::new("id").help("selected map ID on this Linux node").value_name("ID").value_parser(object_id).required(true))
        .arg(Arg::new("duration").long("duration").help("window of 1 to 300 seconds after READY (default 30)").value_name("SECONDS").value_parser(record_duration).default_value("30"))
        .arg(Arg::new("out").long("out").help("stream to a new JSON Lines file").value_name("NEW_FILE"))
}

pub(super) fn maps_operations() -> Command {
    Command::new("operations")
        .about("Review a saved map operation or counter window")
        .arg(Arg::new("file").required(true))
        .arg(
            Arg::new("failures")
                .long("failures")
                .help("select failed operations and failure counters")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("find")
                .long("find")
                .help("search operation, PID, task, errno, key or recorded inner-map ID")
                .default_value(""),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("include source, coverage, final counters and selected events")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_record() -> Command {
    Command::new("record")
        .about("Record a bounded, node-wide map event window")
        .arg(Arg::new("kind").help("record successful userspace map creations and deferred cleanup of observed instances").value_parser(["lifecycle"]).required(true))
        .arg(Arg::new("duration").long("duration").help("window after the source is ready, from 1 to 300 seconds (default 30)").value_name("SECONDS").value_parser(record_duration).default_value("30.0"))
        .arg(Arg::new("out").long("out").help("write JSON Lines to a new file (default: stdout)").value_name("NEW_FILE"))
}

pub(super) fn maps_history() -> Command {
    Command::new("history")
        .about("Read a saved node-wide map lifecycle window")
        .arg(Arg::new("file").required(true))
        .arg(
            Arg::new("name")
                .long("name")
                .help("filter events by map name, type or exact ID")
                .default_value(""),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("include the recording boundaries and matching events as JSON")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_keys() -> Command {
    Command::new("keys")
        .about(KEY_WALK_DESCRIPTION)
        .arg(
            Arg::new("id")
                .help("map ID on this Linux host, optional with --pin")
                .value_name("ID")
                .value_parser(object_id)
                .num_args(0..=1),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open this pinned map read-only and verify its ID if supplied")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("limit")
                .long("limit")
                .help("stop after 1 to 64 distinct keys (default 8)")
                .value_name("N")
                .value_parser(key_limit)
                .default_value("8"),
        )
        .arg(
            Arg::new("max_steps")
                .long("max-steps")
                .help("maximum get-next-key calls (1 to 4096, default 256)")
                .value_name("N")
                .value_parser(steps)
                .default_value("256"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("include the walk limits, read times and stop reason")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_sample_key() -> Command {
    Command::new("sample-key")
        .about("Read a supported map value or a map or program reference at one key")
        .arg(
            Arg::new("key_hex")
                .long("key-hex")
                .help("exact key bytes, e.g. 00000000 for array index 0")
                .value_name("HEX")
                .value_parser(hex_key)
                .required(true),
        )
        .arg(
            Arg::new("after")
                .long("after")
                .help("read the same key again after this wait (up to 60 seconds)")
                .value_name("SECONDS")
                .value_parser(short_wait),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("include all value bytes, CPU slots and read times")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("id")
                .help("map ID on this Linux host, optional with --pin")
                .value_name("ID")
                .value_parser(object_id)
                .num_args(0..=1),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open this pinned map read-only and verify its ID if supplied")
                .value_name("PATH"),
        )
}

pub(super) fn maps_count_keys() -> Command {
    Command::new("count-keys")
        .about("Count distinct keys visited in one bounded hash map walk")
        .arg(
            Arg::new("id")
                .help("map ID on this Linux host, optional with --pin")
                .value_name("ID")
                .value_parser(object_id)
                .num_args(0..=1),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open this pinned map read-only and verify its ID if supplied")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("max_steps")
                .long("max-steps")
                .help("maximum get-next-key calls (1 to 4096, default 256)")
                .value_name("N")
                .value_parser(steps)
                .default_value("256"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("include the walk limits, read times and stop reason")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_access() -> Command {
    Command::new("access")
        .about("Read program access flags and the current userspace freeze state")
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("include map identity, timestamps and source")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("id")
                .help("map ID on this Linux host, optional with --pin")
                .value_name("ID")
                .value_parser(object_id)
                .num_args(0..=1),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open this pinned map read-only and verify its ID if supplied")
                .value_name("PATH"),
        )
}

pub(super) fn maps_occupancy() -> Command {
    Command::new("occupancy")
        .about("Sample member counts of a hash or LRU hash, including per-CPU variants")
        .arg(
            Arg::new("id")
                .help("map ID on this Linux host")
                .value_name("ID")
                .value_parser(object_id)
                .required(true),
        )
        .arg(
            Arg::new("samples")
                .long("samples")
                .help("number of observations, 1 to 3600 (default 1)")
                .value_name("N")
                .value_parser(integer)
                .default_value("1"),
        )
        .arg(
            Arg::new("interval")
                .long("interval")
                .help("sampling period, 0.1 to 3600 seconds (default 1)")
                .value_name("SECONDS")
                .value_parser(interval)
                .default_value("1.0"),
        )
        .arg(
            Arg::new("jsonl")
                .long("jsonl")
                .help("stream scope then timestamped samples as JSON Lines")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_explore() -> Command {
    Command::new("explore")
        .about("Open saved map samples in the terminal")
        .arg(
            Arg::new("files")
                .help("observations and evidence files, or one saved terminal session")
                .num_args(0..),
        )
        .arg(
            Arg::new("out")
                .long("out")
                .help("export a standalone HTML workspace instead"),
        )
        .arg(
            Arg::new("open")
                .long("open")
                .help("open the exported --out HTML in the default browser")
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn maps_capture() -> Command {
    Command::new("capture")
        .about("Record visible map and program metadata on this Linux machine")
        .arg(pin_directory())
        .arg(
            Arg::new("backend")
                .long("backend")
                .help("live inventory source: native libbpf (default) or bpftool")
                .value_parser(["auto", "bpftool", "native"]),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("also read the map at this exact absolute pin path"),
        )
        .arg(
            Arg::new("out")
                .long("out")
                .help("new observation file")
                .required(true),
        )
}

pub(super) fn maps_list() -> Command {
    Command::new("list")
        .about("Find observed map IDs, program IDs and their names")
        .arg(Arg::new("file").required(true))
        .arg(
            Arg::new("programs")
                .long("programs")
                .help("list programs and their reported map IDs")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("program")
                .long("program")
                .help("list maps referenced by this program")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("name")
                .long("name")
                .help("case-insensitive substring of the observed object name"),
        )
        .arg(
            Arg::new("expect_id")
                .long("expect-id")
                .help("require an independently received observation ID"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("print the structured result")
                .action(ArgAction::SetTrue),
        )
        .group(ArgGroup::new("or_programs_program").args(["programs", "program"]))
}

pub(super) fn maps_inspect() -> Command {
    Command::new("inspect")
        .about("Check a map and an optional program in one observation")
        .arg(Arg::new("file").required(true))
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("use the path explicitly read during capture")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("map")
                .long("map")
                .help("use this numeric map ID")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("program")
                .long("program")
                .help("check this program in the selected or second observation")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("html")
                .long("html")
                .help("also save a self-contained HTML investigation")
                .value_name("NEW_FILE"),
        )
        .arg(
            Arg::new("expect_id")
                .long("expect-id")
                .help("require an independently received observation ID"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("print the structured result")
                .action(ArgAction::SetTrue),
        )
        .group(
            ArgGroup::new("or_pin_map")
                .args(["pin", "map"])
                .required(true),
        )
}

pub(super) fn maps_compare() -> Command {
    Command::new("compare")
        .about("Check the same pin path or numeric ID in two observation windows")
        .arg(Arg::new("before").required(true))
        .arg(Arg::new("after").required(true))
        .arg(
            Arg::new("expect_before_id")
                .long("expect-before-id")
                .help("require this independently received first observation ID"),
        )
        .arg(
            Arg::new("expect_after_id")
                .long("expect-after-id")
                .help("require this independently received second observation ID"),
        )
        .arg(
            Arg::new("before_program")
                .long("before-program")
                .help("program to check in the first observation")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("use the path explicitly read during capture")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("map")
                .long("map")
                .help("use this numeric map ID")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("program")
                .long("program")
                .help("check this program in the selected or second observation")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("html")
                .long("html")
                .help("also save a self-contained HTML investigation")
                .value_name("NEW_FILE"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("print the structured result")
                .action(ArgAction::SetTrue),
        )
        .group(
            ArgGroup::new("or_pin_map")
                .args(["pin", "map"])
                .required(true),
        )
}

pub(super) fn maps_source() -> Command {
    Command::new("source")
        .about("Read the command, status and original output for a source")
        .arg(Arg::new("file").required(true))
        .arg(
            Arg::new("source")
                .value_parser([
                    "maps",
                    "programs",
                    "program_refs",
                    "pin",
                    "pin_read",
                    "pin_directory",
                ])
                .required(true),
        )
        .arg(
            Arg::new("expect_id")
                .long("expect-id")
                .help("require an independently received observation ID"),
        )
}

pub(super) fn list() -> Command {
    Command::new("list")
        .about("Print one inventory of the BPF maps visible on this host.")
        .arg(pin_directory().conflicts_with("files"))
        .arg(Arg::new("files").long("from").help("read a saved inventory or session").value_name("FILE").action(ArgAction::Append))
        .arg(Arg::new("save").long("save").help("save this entire live inventory to a new file, including rows hidden by filters").value_name("FILE"))
        .arg(Arg::new("pin").long("include-pin").help("also resolve this fixed path in the live inventory").value_name("PATH"))
        .arg(Arg::new("backend").long("backend").help("source for live enumeration").value_parser(["auto", "bpftool", "native"]))
        .arg(Arg::new("map_type").long("type").help("select an exact kernel map type").value_name("TYPE"))
        .arg(Arg::new("name").long("filter").help("filter by name, ID or type").value_name("TEXT").default_value(""))
        .arg(Arg::new("sort").long("sort").help("order the displayed maps").value_parser(["id", "name", "type", "programs", "capacity"]))
        .arg(Arg::new("reverse").long("reverse").help("reverse the sort order").action(ArgAction::SetTrue))
        .arg(Arg::new("format").long("format").help("print text (default), formatted JSON or one JSON line").value_parser(["text", "json", "jsonl"]).default_value("text"))
        .arg(Arg::new("as_json").long("json").help("same as --format json").action(ArgAction::SetTrue))
        .group(ArgGroup::new("or_files_save").args(["files", "save"]))
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn read() -> Command {
    Command::new("read")
        .about("Read the current value of one map key or array slot.")
        .arg(
            Arg::new("index")
                .long("index")
                .help("decimal index of an array slot")
                .value_name("N")
                .value_parser(index),
        )
        .arg(
            Arg::new("key_hex")
                .long("key-hex")
                .help("the complete key in hexadecimal bytes")
                .value_name("HEX")
                .value_parser(hex_key),
        )
        .arg(
            Arg::new("id")
                .long("map")
                .help("live map ID on this Linux host")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open a pinned map, optionally verifying its ID with --map")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("print text (default), formatted JSON or one JSON line")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("same as --format json")
                .action(ArgAction::SetTrue),
        )
        .group(
            ArgGroup::new("or_index_key_hex")
                .args(["index", "key_hex"])
                .required(true),
        )
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn keys() -> Command {
    Command::new("keys")
        .about(KEY_WALK_DESCRIPTION)
        .arg(
            Arg::new("limit")
                .long("limit")
                .help("stop after 1 to 64 distinct keys (default 8)")
                .value_name("N")
                .value_parser(key_limit)
                .default_value("8"),
        )
        .arg(
            Arg::new("max_steps")
                .long("max-steps")
                .help("maximum get-next-key calls (1 to 4096, default 256)")
                .value_name("N")
                .value_parser(steps)
                .default_value("256"),
        )
        .arg(
            Arg::new("id")
                .long("map")
                .help("live map ID on this Linux host")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open a pinned map, optionally verifying its ID with --map")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("print text (default), formatted JSON or one JSON line")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("same as --format json")
                .action(ArgAction::SetTrue),
        )
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn access() -> Command {
    Command::new("access")
        .about("Check BPF program access flags and the userspace freeze state.")
        .arg(
            Arg::new("id")
                .long("map")
                .help("live map ID on this Linux host")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open a pinned map, optionally verifying its ID with --map")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("print text (default), formatted JSON or one JSON line")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("same as --format json")
                .action(ArgAction::SetTrue),
        )
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn stats() -> Command {
    Command::new("stats")
        .about("Measure operations, occupancy, drops and application counters.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(stats_operations())
        .subcommand(stats_occupancy())
        .subcommand(stats_drops())
        .subcommand(stats_counter())
}

pub(super) fn stats_operations() -> Command {
    Command::new("operations")
        .about("count requests or kernel function returns for one map")
        .arg(Arg::new("map_id").long("map").value_name("ID").value_parser(object_id))
        .arg(Arg::new("pin").long("pin").help("open this pinned map, optionally verifying --map ID").value_name("PATH"))
        .arg(Arg::new("source").long("source").help("count qualified userspace requests (default) or ordinary hash function returns").value_parser(["syscalls", "hash-endpoints"]))
        .arg(Arg::new("duration").long("duration").help("time after READY, from 100ms to 1h (default 30s)").value_name("TIME").value_parser(duration))
        .arg(Arg::new("bucket").long("bucket").help("count returns in fixed intervals, e.g. 500ms (at most 512 intervals)").value_name("TIME").value_parser(duration))
        .arg(Arg::new("save").long("save").help("save live source records to a new private file").value_name("FILE"))
        .arg(Arg::new("file").long("from").help("open a saved operation count window").value_name("FILE"))
        .arg(Arg::new("failures").long("failures").help("show only negative return codes in the report").action(ArgAction::SetTrue))
        .arg(Arg::new("format").long("format").help("text or JSON report, or streaming JSON Lines source records").value_parser(["text", "json", "jsonl"]).default_value("text"))
}

pub(super) fn stats_occupancy() -> Command {
    Command::new("occupancy")
        .about("Sample hash members or bytes waiting in a ring buffer.")
        .arg(
            Arg::new("map_id")
                .long("map")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(Arg::new("pin").long("pin").value_name("PATH"))
        .arg(
            Arg::new("interval")
                .long("interval")
                .help("time between samples (default 1s)")
                .value_name("TIME")
                .value_parser(duration),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("bounded observation time (default 30s)")
                .value_name("TIME")
                .value_parser(duration),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("reopen a saved measurement")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("write each reading to a new private JSON Lines file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
}

pub(super) fn stats_drops() -> Command {
    Command::new("drops")
        .about("Count packets dropped while entering a cpu map queue.")
        .arg(
            Arg::new("map_id")
                .long("map")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(Arg::new("pin").long("pin").value_name("PATH"))
        .arg(
            Arg::new("interval")
                .long("interval")
                .help("time between samples (default 1s)")
                .value_name("TIME")
                .value_parser(duration),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("bounded observation time (default 30s)")
                .value_name("TIME")
                .value_parser(duration),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("reopen a saved measurement")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("write each reading to a new private JSON Lines file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
}

pub(super) fn stats_counter() -> Command {
    Command::new("counter")
        .about("Measure growth in a declared unsigned cumulative field.")
        .arg(
            Arg::new("map_id")
                .long("map")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(Arg::new("pin").long("pin").value_name("PATH"))
        .arg(
            Arg::new("index")
                .long("index")
                .value_name("N")
                .value_parser(index),
        )
        .arg(
            Arg::new("key_hex")
                .long("key-hex")
                .value_name("HEX")
                .value_parser(hex_key),
        )
        .arg(
            Arg::new("encoding")
                .long("as")
                .help("unsigned field width and byte order")
                .value_parser(["u8", "u16le", "u16be", "u32le", "u32be", "u64le", "u64be"]),
        )
        .arg(
            Arg::new("offset")
                .long("offset")
                .help("field offset within a structured value")
                .value_name("BYTES")
                .value_parser(integer),
        )
        .arg(
            Arg::new("unit")
                .long("unit")
                .help("application unit, such as calls, packets or bytes"),
        )
        .arg(
            Arg::new("interval")
                .long("interval")
                .help("time between live reads (default 1s)")
                .value_name("TIME")
                .value_parser(duration),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("live observation duration (default 30s)")
                .value_name("TIME")
                .value_parser(duration),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("interpret a saved watch or point readings")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("save the live field declaration and raw readings")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .group(ArgGroup::new("or_index_key_hex").args(["index", "key_hex"]))
}

pub(super) fn diff() -> Command {
    Command::new("diff")
        .about("compare inventories, bindings or two reads of one key")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(diff_inventory())
        .subcommand(diff_bindings())
        .subcommand(diff_value())
}

pub(super) fn diff_inventory() -> Command {
    Command::new("inventory")
        .about("compare two saved inventories by type and map ID")
        .arg(
            Arg::new("before")
                .help("the earlier saved inventory")
                .required(true),
        )
        .arg(
            Arg::new("after")
                .help("the later saved inventory")
                .required(true),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(Arg::new("as_json").long("json").action(ArgAction::SetTrue))
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn diff_bindings() -> Command {
    Command::new("bindings")
        .about("resolve the same pin and check a program in each inventory")
        .arg(
            Arg::new("before")
                .help("the earlier saved inventory")
                .required(true),
        )
        .arg(
            Arg::new("after")
                .help("the later saved inventory")
                .required(true),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("exact pin path captured in both windows")
                .value_name("PATH")
                .required(true),
        )
        .arg(
            Arg::new("before_program")
                .long("before-program")
                .help("program ID in the earlier window")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("after_program")
                .long("after-program")
                .help("program ID in the later window")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(Arg::new("as_json").long("json").action(ArgAction::SetTrue))
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn diff_value() -> Command {
    Command::new("value")
        .about("read one key twice on a held map descriptor")
        .arg(
            Arg::new("id")
                .long("map")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open this pin, checking an ID if supplied")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("index")
                .long("index")
                .help("decimal index of an array slot")
                .value_name("N")
                .value_parser(index),
        )
        .arg(
            Arg::new("key_hex")
                .long("key-hex")
                .help("the complete key in hexadecimal bytes")
                .value_name("HEX")
                .value_parser(hex_key),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("replay a saved pair of key readings")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("after")
                .long("interval")
                .help("delay between reads, 100ms to 60s (default 1s)")
                .value_parser(duration),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("save both original readings to a new file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(Arg::new("as_json").long("json").action(ArgAction::SetTrue))
        .group(ArgGroup::new("or_index_key_hex").args(["index", "key_hex"]))
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn relations() -> Command {
    Command::new("relations")
        .about("Find direct program references, process map FDs or a pin binding.")
        .arg(
            Arg::new("map")
                .long("map")
                .help("look up a map ID, or check the expected ID for a pin")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("kind")
                .long("kind")
                .help("relation for --map (default program)")
                .value_parser(["program", "process"]),
        )
        .arg(
            Arg::new("backend")
                .long("backend")
                .help("source for live program relationships")
                .value_parser(["auto", "bpftool", "native"]),
        )
        .arg(
            Arg::new("pid")
                .long("pid")
                .help("find maps directly opened by this process")
                .value_name("PID")
                .value_parser(pid),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("resolve this absolute bpffs pin to a map")
                .value_name("PATH"),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("query the corresponding saved inventory or FD scan")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("same as --format json")
                .action(ArgAction::SetTrue),
        )
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}

pub(super) fn watch() -> Command {
    Command::new("watch")
        .about("Read one key or array slot repeatedly on the same live map.")
        .arg(
            Arg::new("map_id")
                .long("map")
                .help("live kernel map ID")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open a pinned map, optionally verifying its ID with --map"),
        )
        .arg(
            Arg::new("index")
                .long("index")
                .help("decimal index of an array slot")
                .value_name("N")
                .value_parser(index),
        )
        .arg(
            Arg::new("key_hex")
                .long("key-hex")
                .help("the complete key in hexadecimal bytes")
                .value_name("HEX")
                .value_parser(hex_key),
        )
        .arg(
            Arg::new("interval")
                .long("interval")
                .help("time between reads (default 1s)")
                .value_parser(duration)
                .default_value("1.0"),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("total observation time (default 30s)")
                .value_parser(duration)
                .default_value("30.0"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("write each reading to a new private JSON Lines file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("display readings as text, a final JSON report, or streaming JSON Lines")
                .value_parser(["text", "json", "jsonl"])
                .default_value("text"),
        )
        .group(
            ArgGroup::new("or_index_key_hex")
                .args(["index", "key_hex"])
                .required(true),
        )
}

pub(super) fn trace() -> Command {
    Command::new("trace")
        .about("Record live map events during a bounded time window.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(trace_operations())
        .subcommand(trace_lifecycle())
        .subcommand(trace_replacements())
}

pub(super) fn trace_operations() -> Command {
    Command::new("operations")
        .about("Record completed userspace requests on one map.")
        .arg(
            Arg::new("map_id")
                .long("map")
                .help("kernel map ID")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open a pinned map, optionally verifying its ID with --map"),
        )
        .arg(
            Arg::new("key_bytes")
                .long("key-bytes")
                .help("include up to 16 leading key bytes when available (default 0)")
                .value_name("N")
                .value_parser([
                    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14",
                    "15", "16",
                ])
                .default_value("0"),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("time after READY, from 100ms to 1h (default 30s)")
                .value_name("TIME")
                .value_parser(duration)
                .default_value("30.0"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("stream the complete recording to a new private file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("print live text or streaming JSON Lines")
                .value_parser(["text", "jsonl"])
                .default_value("text"),
        )
}

pub(super) fn trace_lifecycle() -> Command {
    Command::new("lifecycle")
        .about("Record map creation and deferred release across the host.")
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("time after READY, from 100ms to 1h (default 30s)")
                .value_name("TIME")
                .value_parser(duration)
                .default_value("30.0"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("stream the complete recording to a new private file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("print live text or streaming JSON Lines")
                .value_parser(["text", "jsonl"])
                .default_value("text"),
        )
}

pub(super) fn trace_replacements() -> Command {
    Command::new("replacements")
        .about("Record inner-map reference replacements at one array index.")
        .arg(
            Arg::new("map_id")
                .long("map")
                .help("kernel map ID")
                .value_name("ID")
                .value_parser(object_id),
        )
        .arg(
            Arg::new("pin")
                .long("pin")
                .help("open a pinned map, optionally verifying its ID with --map"),
        )
        .arg(
            Arg::new("index")
                .long("index")
                .help("index of the outer array slot")
                .value_name("N")
                .value_parser(integer)
                .required(true),
        )
        .arg(
            Arg::new("duration")
                .long("duration")
                .help("time after READY, from 100ms to 1h (default 30s)")
                .value_name("TIME")
                .value_parser(duration)
                .default_value("30.0"),
        )
        .arg(
            Arg::new("save")
                .long("save")
                .help("stream the complete recording to a new private file")
                .value_name("FILE"),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .help("print live text or streaming JSON Lines")
                .value_parser(["text", "jsonl"])
                .default_value("text"),
        )
}

pub(super) fn ui() -> Command {
    Command::new("ui")
        .about("Open the live map inventory or a saved file in the terminal.")
        .arg(pin_directory().conflicts_with("file"))
        .arg(
            Arg::new("backend")
                .long("backend")
                .help("live inventory source (default: native libbpf)")
                .value_parser(["auto", "bpftool", "native"]),
        )
        .arg(
            Arg::new("file")
                .long("from")
                .help("open a saved map inventory or recording")
                .value_name("FILE"),
        )
}

pub(super) fn report() -> Command {
    Command::new("report")
        .about("Print a saved map inventory or recording.")
        .arg(
            Arg::new("files")
                .help("saved inventory, session, or measurement")
                .value_name("FILE")
                .required(true),
        )
        .arg(
            Arg::new("name")
                .long("filter")
                .help("find matching maps or recorded events")
                .value_name("TEXT")
                .default_value(""),
        )
        .arg(
            Arg::new("failures")
                .long("failures")
                .help("show negative returns in a saved map operation window")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_parser(["text", "json"])
                .default_value("text"),
        )
        .arg(
            Arg::new("as_json")
                .long("json")
                .help("same as --format json")
                .action(ArgAction::SetTrue),
        )
        .group(ArgGroup::new("or_format_as_json").args(["format", "as_json"]))
}
