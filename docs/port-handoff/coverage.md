# iDroid kernel function coverage

Run from the port worktree root to reproduce the report below.

```sh
set -eu
export LC_ALL=C
ref=$(git rev-parse --path-format=absolute --git-common-dir)/../out/ref/idroid
printf 'Snapshot %s, branch %s at %s, iDroid 2340844.\n\n' "$(date -I)" "$(git branch --show-current)" "$(git rev-parse --short HEAD)"
printf 'Counts measure same-module function names. A sole todo! or todo_port! placeholder is excluded. Static means an explicit static specifier.\n'
yes=0
total=0
for file in "$ref"/kernel/*.cpp; do
    base=$(basename "$file" .cpp)
    printf '\n## %s.cpp\n\n| C++ definition | Static | Rust fn | Status |\n| --- | --- | --- | --- |\n' "$base"
    rows=$(git -C "$ref" show "2340844:kernel/$base.cpp" | awk '
        FILENAME != "-" {
            line=$0; sub(/\/\/.*/, "", line)
            if (match(line, /^[ \t]*((pub(\([^)]*\))?|unsafe|async|const|extern "[^"]+") +)*fn +[[:alnum:]_]+/)) {
                name=substr(line,RSTART,RLENGTH); sub(/.*fn +/,"",name)
                body=substr(line,RLENGTH+1)
                while (body !~ /[{;]/ && getline line > 0) body=body " " line
                if (body !~ /[{]/) next
                sub(/^[^{]*[{]/,"",body)
                while (body !~ /}/ && getline line > 0) {sub(/\/\/.*/,"",line); body=body " " line}
                state[name]=(body ~ /^[ \t]*(todo|todo_port)![ \t]*\(.*\)[ \t]*;?[ \t]*}/ ? "todo!()" : "yes")
            }
            next
        }
        /^[[:alpha:]_\[]/ {
            sig=$0; sub(/\/\/.*/, "", sig)
            if (sig !~ /\(/ || sig ~ /^(static_assert|struct |class |using |typedef )/) next
            prefix=sig; sub(/\(.*/, "", prefix)
            if (prefix ~ /[=;]/ || !match(prefix,/[[:alpha:]_][[:alnum:]_:]*[ \t]*$/)) next
            cpp=substr(prefix,RSTART,RLENGTH); sub(/[ \t]+$/, "", cpp)
            if (cpp==prefix && cpp !~ /::/) next
            while (sig !~ /[;{]/ && getline line > 0) {sub(/\/\/.*/,"",line); sig=sig " " line}
            if (sig !~ /^[^;{]*[{]/) next
            name=cpp; sub(/.*::/,"",name)
            while (match(name,/[A-Z][A-Z][a-z]/)) name=substr(name,1,RSTART) "_" substr(name,RSTART+1)
            while (match(name,/[a-z0-9][A-Z]/)) name=substr(name,1,RSTART) "_" substr(name,RSTART+1)
            name=tolower(name)
            printf "| %c%s%c | %s | %c%s%c | %s |\n",96,cpp,96,(prefix ~ /(^| )static / ? "yes" : "no"),96,name,96,(name in state ? state[name] : "no")
        }' "runtime/ikernel/src/$base.rs" -)
    printf '%s\n' "$rows"
    set -- $(printf '%s\n' "$rows" | awk '/^[|]/{n++; if ($(NF-1)=="yes") p++} END{print p+0,n+0}')
    printf '\nported %s of %s\n' "$1" "$2"
    yes=$((yes + $1))
    total=$((total + $2))
done
printf '\nOverall ported %s of %s\n' "$yes" "$total"
```

Snapshot 2026-12-13, branch native-runtime/ikernel-rust at 82891ae6, iDroid 2340844.

Counts measure same-module function names. A sole todo! or todo_port! placeholder is excluded. Static means an explicit static specifier.

## battery.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `watch_main` | no | `watch_main` | yes |
| `init` | no | `init` | yes |
| `wait_for_report` | no | `wait_for_report` | yes |
| `report` | no | `report` | yes |
| `current` | no | `current` | yes |
| `add_interest` | no | `add_interest` | yes |
| `before_fork` | no | `before_fork` | yes |
| `after_fork` | no | `after_fork` | yes |

ported 8 of 8

## bsd.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `gp` | no | `gp` | no |
| `gstr` | no | `gstr` | no |
| `host` | no | `host` | no |
| `fd_guest_path` | no | `fd_guest_path` | no |
| `disk_node` | no | `disk_node` | no |
| `host_path_is_disk` | no | `host_path_is_disk` | no |
| `fd_is_disk` | no | `fd_is_disk` | no |
| `disk_stat` | no | `disk_stat` | no |
| `at_path` | no | `at_path` | no |
| `open_camera` | no | `open_camera` | no |
| `open_haptic` | no | `open_haptic` | no |
| `do_open` | no | `do_open` | no |
| `do_stat` | no | `do_stat` | no |
| `linux_prot` | no | `linux_prot` | no |
| `do_mmap` | no | `do_mmap` | no |
| `rlimit_resource` | no | `rlimit_resource` | no |
| `fcntl_flags_from_linux` | no | `fcntl_flags_from_linux` | no |
| `do_fcntl` | no | `do_fcntl` | no |
| `baud_to_darwin` | no | `baud_to_darwin` | no |
| `baud_to_linux` | no | `baud_to_linux` | no |
| `termios_to_darwin` | no | `termios_to_darwin` | no |
| `termios_to_linux` | no | `termios_to_linux` | no |
| `do_ioctl_termios` | no | `do_ioctl_termios` | no |
| `do_getdirentries64` | no | `do_getdirentries64` | no |
| `ulock_shared` | no | `ulock_shared` | no |
| `ulock_64` | no | `ulock_64` | no |
| `ulock_result` | no | `ulock_result` | no |
| `cv_useq` | no | `cv_useq` | no |
| `psynch_cvwait` | no | `psynch_cvwait` | no |
| `psynch_cvwake` | no | `psynch_cvwake` | no |
| `psynch_cvsignal` | no | `psynch_cvsignal` | no |
| `mutex_slot` | no | `mutex_slot` | no |
| `rw_lower` | no | `rw_lower` | no |
| `rw_higher` | no | `rw_higher` | no |
| `rw_same` | no | `rw_same` | no |
| `rw_diff` | no | `rw_diff` | no |
| `rw_table_lock` | no | `rw_table_lock` | no |
| `rw_table_unlock` | no | `rw_table_unlock` | no |
| `rw_queue` | no | `rw_queue` | no |
| `rw_enqueue` | no | `rw_enqueue` | no |
| `rw_wake_first` | no | `rw_wake_first` | no |
| `rw_count_to` | no | `rw_count_to` | no |
| `rw_check_init` | no | `rw_check_init` | no |
| `rw_grant` | no | `rw_grant` | no |
| `psynch_rw_lock` | no | `psynch_rw_lock` | no |
| `psynch_rw_unlock` | no | `psynch_rw_unlock` | no |
| `reset_sync_after_fork` | no | `reset_sync_after_fork` | todo!() |
| `psynch_mutexwait` | no | `psynch_mutexwait` | no |
| `psynch_mutexdrop` | no | `psynch_mutexdrop` | no |
| `ulock_waiters_lock` | no | `ulock_waiters_lock` | no |
| `ulock_waiters_unlock` | no | `ulock_waiters_unlock` | no |
| `ulock_waiter_enter` | no | `ulock_waiter_enter` | no |
| `ulock_waiter_leave` | no | `ulock_waiter_leave` | no |
| `do_ulock_wait` | no | `do_ulock_wait` | no |
| `do_ulock_wake` | no | `do_ulock_wake` | no |
| `do_exit` | no | `do_exit` | no |
| `eventlink_result` | no | `eventlink_result` | no |
| `eventlink_wait_trap` | no | `eventlink_wait_trap` | no |
| `bsd` | no | `bsd` | todo!() |

ported 0 of 59

## bsd_fd.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `getdirentries64` | no | `getdirentries64` | yes |

ported 1 of 1

## bsd_fs.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `gp` | no | `gp` | no |
| `gstr` | no | `gstr` | no |
| `host` | no | `host` | no |
| `active_mounts` | no | `active_mounts` | no |
| `mount_of` | no | `mount_of` | no |
| `fill_statfs` | no | `fill_statfs` | no |
| `fd_guest_path` | no | `fd_guest_path` | no |
| `at_path` | no | `at_path` | no |
| `at` | no | `at` | no |
| `copy_in_path` | no | `copy_in_path` | no |
| `cmn_size` | no | `cmn_size` | no |
| `clone_tree` | no | `clone_tree` | no |
| `vnode_type` | no | `vnode_type` | no |
| `ino_key` | no | `ino_key` | no |
| `record_inode_path` | no | `record_inode_path` | no |
| `do_getattrlist` | no | `do_getattrlist` | no |
| `xattr_name` | no | `xattr_name` | no |
| `guest_may_write` | no | `guest_may_write` | no |
| `do_setattrlist` | no | `do_setattrlist` | no |
| `mount_point` | no | `mount_point` | todo!() |
| `lookup_inode_path` | no | `lookup_inode_path` | todo!() |
| `volume_dev` | no | `volume_dev` | todo!() |
| `volume_dev` | no | `volume_dev` | todo!() |
| `fs_call` | no | `fs_call` | todo!() |

ported 0 of 24

## bsd_if.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `gateway_to` | no | `gateway_to` | yes |
| `net_if_info` | no | `net_if_info` | yes |
| `read_blob` | no | `read_blob` | yes |
| `put_sin` | no | `put_sin` | yes |
| `net_rt_iflist` | no | `net_rt_iflist` | yes |
| `net_rt_dump` | no | `net_rt_dump` | yes |
| `net_if_mib` | no | `net_if_mib` | yes |
| `net_mib` | no | `net_mib` | yes |
| `net_route_write` | no | `net_route_write` | yes |
| `interface_list` | no | `interface_list` | yes |
| `connection_info` | no | `connection_info` | yes |
| `net_ioctl` | no | `net_ioctl` | yes |

ported 12 of 12

## bsd_lock.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `gp` | no | `gp` | yes |
| `do_fcntl_lock` | no | `do_fcntl_lock` | yes |

ported 2 of 2

## bsd_misc.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `gp` | no | `gp` | no |
| `audit_table` | no | `audit_table` | no |
| `audit_find_locked` | no | `audit_find_locked` | no |
| `audit_alloc_locked` | no | `audit_alloc_locked` | no |
| `audit_write_addr` | no | `audit_write_addr` | no |
| `persona_fill` | no | `persona_fill` | no |
| `personas` | no | `personas` | no |
| `fileports` | no | `fileports` | no |
| `fileport_makeport` | no | `fileport_makeport` | no |
| `fileport_makefd` | no | `fileport_makefd` | no |
| `persona_call` | no | `persona_call` | no |
| `audit_auid_of` | no | `audit_auid_of` | todo!() |
| `misc_call` | no | `misc_call` | todo!() |

ported 0 of 13

## bsd_net.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `gp` | no | `gp` | no |
| `host` | no | `host` | no |
| `open_route_socket` | no | `open_route_socket` | no |
| `set_inert_ctl` | no | `set_inert_ctl` | no |
| `is_inert_ctl` | no | `is_inert_ctl` | no |
| `local_dgram` | no | `local_dgram` | no |
| `sent` | no | `sent` | no |
| `fill_random` | no | `fill_random` | no |
| `lo_name` | no | `lo_name` | no |
| `lo_port` | no | `lo_port` | no |
| `lo_bound_port` | no | `lo_bound_port` | no |
| `inet_udp` | no | `inet_udp` | no |
| `lo_stale` | no | `lo_stale` | no |
| `lo_convert` | no | `lo_convert` | no |
| `lo_route` | no | `lo_route` | no |
| `lo_routed` | no | `lo_routed` | no |
| `lo_sent` | no | `lo_sent` | no |
| `lo_connected` | no | `lo_connected` | no |
| `message_flags` | no | `message_flags` | no |
| `darwin_cmsg_align` | no | `darwin_cmsg_align` | no |
| `control_to_host` | no | `control_to_host` | no |
| `control_to_guest` | no | `control_to_guest` | no |
| `socket_message` | no | `socket_message` | no |
| `open_socket` | no | `open_socket` | no |
| `loopback` | no | `loopback` | no |
| `listen_socket` | no | `listen_socket` | no |
| `accept_socket` | no | `accept_socket` | no |
| `connect_socket` | no | `connect_socket` | no |
| `socket_option` | no | `socket_option` | no |
| `ipv4_route` | no | `ipv4_route` | no |
| `necp_action` | no | `necp_action` | no |
| `resolve4_linux_dns` | no | `resolve4_linux_dns` | no |
| `net_loopback` | no | `net_loopback` | todo!() |
| `net_route_fd` | no | `net_route_fd` | todo!() |
| `net_fd_closed` | no | `net_fd_closed` | todo!() |
| `net_lo_closing` | no | `net_lo_closing` | todo!() |
| `net_lo_reconnect` | no | `net_lo_reconnect` | todo!() |
| `net_lo_closed` | no | `net_lo_closed` | todo!() |
| `resolve4` | no | `resolve4` | todo!() |
| `net_call` | no | `net_call` | todo!() |

ported 0 of 40

## bsd_proc.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `exe_name` | no | `exe_name` | yes |
| `copy_out` | no | `copy_out` | yes |
| `proc_info_extended_id` | no | `proc_info_extended_id` | yes |
| `proc_info` | no | `proc_info` | yes |

ported 4 of 4

## bsd_sysctl.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `ncpu` | no | `ncpu` | no |
| `memsize` | no | `memsize` | no |
| `str` | no | `str` | no |
| `i32` | no | `i32` | no |
| `i64` | no | `i64` | no |
| `by_name` | no | `by_name` | no |
| `by_oid` | no | `by_oid` | no |
| `read_value` | no | `read_value` | no |
| `dyn_find` | no | `dyn_find` | no |
| `dyn_read` | no | `dyn_read` | no |
| `copy_in` | no | `copy_in` | todo!() |
| `copy_out` | no | `copy_out` | todo!() |
| `kern_proc_pid` | no | `kern_proc_pid` | no |
| `sysctl` | no | `sysctl` | todo!() |
| `sysctlbyname` | no | `sysctlbyname` | todo!() |

ported 0 of 15

## codesign.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `be32` | no | `be32` | no |
| `le32` | no | `le32` | no |
| `sha256` | no | `sha256` | no |
| `path_hash` | no | `path_hash` | no |
| `load` | no | `load` | no |
| `sig_of` | no | `sig_of` | no |
| `copy_token` | no | `copy_token` | no |
| `entitlement` | no | `entitlement` | todo!() |
| `csops` | no | `csops` | todo!() |

ported 0 of 9

## commpage.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `put` | no | `put` | no |
| `cntfrq` | no | `cntfrq` | no |
| `cntvct` | no | `cntvct` | no |
| `capabilities` | no | `capabilities` | no |
| `frequency` | no | `frequency` | no |
| `absolute_time` | no | `absolute_time` | no |
| `install` | no | `install` | no |

ported 0 of 7

## darwin.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `err` | no | `err` | todo!() |
| `open_flags_to_linux` | no | `open_flags_to_linux` | todo!() |
| `dev_from_linux` | no | `dev_from_linux` | todo!() |
| `stat_from_linux` | no | `stat_from_linux` | todo!() |
| `set_guest_mode` | no | `set_guest_mode` | todo!() |
| `is_immutable_system_path` | no | `is_immutable_system_path` | todo!() |
| `set_guest_flags` | no | `set_guest_flags` | todo!() |
| `is_macos_sealed_guest_path` | no | `is_macos_sealed_guest_path` | todo!() |
| `is_macos_sealed_host_path` | no | `is_macos_sealed_host_path` | todo!() |
| `is_macos_sealed_fd` | no | `is_macos_sealed_fd` | todo!() |
| `get_guest_flags` | no | `get_guest_flags` | todo!() |
| `default_owner` | no | `default_owner` | todo!() |
| `set_owner` | no | `set_owner` | todo!() |
| `apply_guest_mode` | no | `apply_guest_mode` | todo!() |

ported 0 of 14

## gpu.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `give_back` | no | `give_back` | no |
| `adopt` | no | `adopt` | no |
| `dial` | no | `dial` | no |
| `exchange` | no | `exchange` | no |
| `take_connection` | no | `take_connection` | no |
| `give_connection` | no | `give_connection` | no |
| `end_client` | no | `end_client` | no |
| `plain_call` | no | `plain_call` | no |
| `tell_gone_ports` | no | `tell_gone_ports` | no |
| `host_method` | no | `host_method` | no |
| `use_record` | no | `use_record` | no |
| `use_host` | no | `use_host` | no |
| `present` | no | `present` | no |
| `keep_from` | no | `keep_from` | no |
| `kept_from` | no | `kept_from` | no |
| `kept_from_here` | no | `kept_from_here` | no |
| `open` | no | `open` | no |
| `close` | no | `close` | no |
| `reset` | no | `reset` | no |
| `reset_after_fork` | no | `reset_after_fork` | no |
| `method` | no | `method` | no |
| `event_port_open` | no | `event_port_open` | no |
| `event_method` | no | `event_method` | no |
| `event_port_gone` | no | `event_port_gone` | no |
| `display_call` | no | `display_call` | no |
| `event_wait` | no | `event_wait` | no |
| `event_signal` | no | `event_signal` | no |
| `present_surface` | no | `present_surface` | no |
| `any_call` | no | `any_call` | no |
| `surface_ram` | no | `surface_ram` | no |
| `surface_lock` | no | `surface_lock` | no |
| `surface_gone` | no | `surface_gone` | no |

ported 0 of 32

## hostlink.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `bool` | no | `bool` | no |
| `void` | no | `void` | no |
| `write_all` | no | `write_all` | no |
| `read_all` | no | `read_all` | no |
| `touch_main` | no | `touch_main` | no |
| `now_ms` | no | `now_ms` | no |
| `scan` | no | `scan` | no |
| `serve_client` | no | `serve_client` | no |
| `panel_bind_addr` | no | `panel_bind_addr` | no |
| `listen_main` | no | `listen_main` | no |
| `valid_battery_report` | no | `valid_battery_report` | no |
| `battery_main` | no | `battery_main` | no |
| `torch_cmd_watch` | no | `torch_cmd_watch` | no |
| `torch_main` | no | `torch_main` | no |
| `listen_unix` | no | `listen_unix` | no |
| `audio_main` | no | `audio_main` | no |
| `audio_open` | no | `audio_open` | todo!() |
| `volume_before_fork` | no | `volume_before_fork` | todo!() |
| `volume_after_fork` | no | `volume_after_fork` | todo!() |
| `volume_main` | no | `volume_main` | no |
| `volume_open` | no | `volume_open` | todo!() |
| `start` | no | `start` | todo!() |
| `serve_battery` | no | `serve_battery` | todo!() |
| `battery_before_fork` | no | `battery_before_fork` | todo!() |
| `battery_after_fork` | no | `battery_after_fork` | todo!() |
| `serve_torch` | no | `serve_torch` | todo!() |
| `TorchSession::clear_owner_watch` | no | `clear_owner_watch` | todo!() |
| `TorchSession::sync_owner_watch` | no | `sync_owner_watch` | todo!() |
| `TorchSession::drop_client` | no | `drop_client` | todo!() |
| `TorchSession::send_desired` | no | `send_desired` | todo!() |
| `TorchSession::handle_poll` | no | `handle_poll` | todo!() |
| `TorchSession::shutdown` | no | `shutdown` | todo!() |
| `torch_before_fork` | no | `torch_before_fork` | todo!() |
| `torch_after_fork` | no | `torch_after_fork` | todo!() |
| `set_input_sink` | no | `set_input_sink` | todo!() |
| `power` | no | `power` | todo!() |
| `sensor_interval` | no | `sensor_interval` | todo!() |
| `set_scanout` | no | `set_scanout` | todo!() |
| `changed` | no | `changed` | todo!() |

ported 0 of 39

## identity.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `set` | no | `set` | no |
| `apply` | no | `apply` | no |
| `get` | no | `get` | no |
| `display_scale` | no | `display_scale` | no |
| `configure_display` | no | `configure_display` | no |
| `phone` | no | `phone` | no |
| `watch` | no | `watch` | no |
| `mac` | no | `mac` | no |
| `ios` | no | `ios` | no |

ported 0 of 9

## iokit.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `init_panel_power` | no | `init_panel_power` | no |
| `said_before` | no | `said_before` | no |
| `equal` | no | `equal` | no |
| `ser` | no | `ser` | no |
| `serialize` | no | `serialize` | no |
| `xml` | no | `xml` | no |
| `add_node` | no | `add_node` | no |
| `add_virtual_services` | no | `add_virtual_services` | no |
| `add_network_stack` | no | `add_network_stack` | no |
| `add_smc` | no | `add_smc` | no |
| `add_haptics` | no | `add_haptics` | no |
| `make_num` | no | `make_num` | no |
| `set_prop` | no | `set_prop` | no |
| `sync_display_timing` | no | `sync_display_timing` | no |
| `size_disk` | no | `size_disk` | no |
| `load` | no | `load` | no |
| `battery_prop` | no | `battery_prop` | no |
| `read_battery` | no | `read_battery` | no |
| `node_properties` | no | `node_properties` | no |
| `conforms` | no | `conforms` | no |
| `plane_bit` | no | `plane_bit` | no |
| `children_in` | no | `children_in` | no |
| `name_matches` | no | `name_matches` | no |
| `from_path` | no | `from_path` | no |
| `path_of` | no | `path_of` | no |
| `prop_match` | no | `prop_match` | no |
| `matches` | no | `matches` | no |
| `match_all` | no | `match_all` | no |
| `release_fast_path` | no | `release_fast_path` | no |
| `object_port` | no | `object_port` | no |
| `iterator_port` | no | `iterator_port` | no |
| `parse_matching` | no | `parse_matching` | no |
| `describe` | no | `describe` | no |
| `prop_bytes` | no | `prop_bytes` | no |
| `ool_reply` | no | `ool_reply` | no |
| `front_lock` | no | `front_lock` | no |
| `front_unlock` | no | `front_unlock` | no |
| `present` | no | `present` | no |
| `frames_now_ns` | no | `frames_now_ns` | no |
| `frames_now_ms` | no | `frames_now_ms` | no |
| `frames_note` | no | `frames_note` | no |
| `show_swaps` | no | `show_swaps` | no |
| `swaps_blank` | no | `swaps_blank` | no |
| `swap_event_name` | no | `swap_event_name` | no |
| `swap_end` | no | `swap_end` | no |
| `reset_after_fork` | no | `reset_after_fork` | no |
| `hid_service` | no | `hid_service` | no |
| `hid_service_for` | no | `hid_service_for` | no |
| `now_ns` | no | `now_ns` | no |
| `mach_time_of` | no | `mach_time_of` | no |
| `touches_note` | no | `touches_note` | no |
| `hid_enqueue` | no | `hid_enqueue` | no |
| `touch_from_host` | no | `touch_from_host` | no |
| `enqueue_key` | no | `enqueue_key` | no |
| `wheel_from_host` | no | `wheel_from_host` | no |
| `motion_from_host` | no | `motion_from_host` | no |
| `orientation_from_host` | no | `orientation_from_host` | no |
| `device_motion_from_host` | no | `device_motion_from_host` | no |
| `motion_sensor_of` | no | `motion_sensor_of` | no |
| `hid_node_of` | no | `hid_node_of` | no |
| `motion_sensor_of` | no | `motion_sensor_of` | no |
| `motion_properties` | no | `motion_properties` | no |
| `pointer_from_host` | no | `pointer_from_host` | no |
| `input_from_host` | no | `input_from_host` | no |
| `submit_button` | no | `submit_button` | no |
| `deliver_buttons` | no | `deliver_buttons` | no |
| `button_method` | no | `button_method` | no |
| `accepting` | no | `accepting` | no |
| `num_of` | no | `num_of` | no |
| `surface_props` | no | `surface_props` | no |
| `init_input` | no | `init_input` | no |
| `disk_node` | no | `disk_node` | no |
| `user_client_trap` | no | `user_client_trap` | no |
| `serve` | no | `serve` | no |
| `init` | no | `init` | no |

ported 0 of 75

## iosurface.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `file_of` | no | `file_of` | no |
| `find` | no | `find` | no |
| `ram_room` | no | `ram_room` | no |
| `local` | no | `local` | no |
| `align` | no | `align` | no |
| `layout_rows` | no | `layout_rows` | no |
| `layout` | no | `layout` | no |
| `attach` | no | `attach` | no |
| `detach` | no | `detach` | no |
| `drop_global` | no | `drop_global` | no |
| `reply` | no | `reply` | no |
| `word` | no | `word` | no |
| `lookup` | no | `lookup` | no |
| `port_gone` | no | `port_gone` | no |
| `init` | no | `init` | no |
| `reset` | no | `reset` | no |
| `reset_after_fork` | no | `reset_after_fork` | no |
| `create_failed` | no | `create_failed` | no |
| `method` | no | `method` | no |
| `trap` | no | `trap` | no |
| `hold` | no | `hold` | no |
| `unhold` | no | `unhold` | no |
| `pages_for_gpu` | no | `pages_for_gpu` | no |
| `cpu_reads` | no | `cpu_reads` | no |

ported 0 of 24

## ipc.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `names` | no | `names` | no |
| `rev` | no | `rev` | no |
| `note_rev_task` | no | `note_rev_task` | no |
| `remove_rev_task` | no | `remove_rev_task` | no |
| `set_rev` | no | `set_rev` | no |
| `clear_rev` | no | `clear_rev` | no |
| `name_of` | no | `name_of` | no |
| `index_of` | no | `index_of` | no |
| `entry_in` | no | `entry_in` | no |
| `entry` | no | `entry` | no |
| `free_port` | no | `free_port` | no |
| `alloc_port` | no | `alloc_port` | no |
| `port_key` | no | `port_key` | no |
| `port_for_key` | no | `port_for_key` | no |
| `alloc_name_in` | no | `alloc_name_in` | no |
| `owner_link` | no | `owner_link` | no |
| `owner_unlink` | no | `owner_unlink` | no |
| `alloc_name` | no | `alloc_name` | no |
| `port_alive` | no | `port_alive` | no |
| `make_notify_ref` | no | `make_notify_ref` | no |
| `notify_alive` | no | `notify_alive` | no |
| `so_dn_add` | no | `so_dn_add` | no |
| `so_dn_remove` | no | `so_dn_remove` | no |
| `detach_dn_notify` | no | `detach_dn_notify` | no |
| `free_name_in` | no | `free_name_in` | no |
| `free_name` | no | `free_name` | no |
| `post_hook` | no | `post_hook` | no |
| `wake` | no | `wake` | no |
| `list_add` | no | `list_add` | no |
| `list_remove` | no | `list_remove` | no |
| `list_free` | no | `list_free` | no |
| `in_set` | no | `in_set` | no |
| `leave_sets` | no | `leave_sets` | no |
| `destroy_set` | no | `destroy_set` | no |
| `notify` | no | `notify` | no |
| `drop_io_callbacks` | no | `drop_io_callbacks` | no |
| `handle_object` | no | `handle_object` | no |
| `eventlink_peer` | no | `eventlink_peer` | no |
| `eventlink_end` | no | `eventlink_end` | no |
| `drop_send` | no | `drop_send` | no |
| `notify_send_once` | no | `notify_send_once` | no |
| `release_right` | no | `release_right` | no |
| `destroy_msg` | no | `destroy_msg` | no |
| `enqueue` | no | `enqueue` | no |
| `kill_port` | no | `kill_port` | no |
| `insert_in` | no | `insert_in` | no |
| `insert` | no | `insert` | no |
| `insert_notify_prev` | no | `insert_notify_prev` | no |
| `result_type` | no | `result_type` | no |
| `copyin` | no | `copyin` | no |
| `trailer_size` | no | `trailer_size` | no |
| `desc_size` | no | `desc_size` | no |
| `msg_size` | no | `msg_size` | no |
| `copyin_msg` | no | `copyin_msg` | no |
| `free_msg_storage` | no | `free_msg_storage` | no |
| `activate_io_interest` | no | `activate_io_interest` | no |
| `prepare_copyout_msg` | no | `prepare_copyout_msg` | no |
| `finish_copyout_msg` | no | `finish_copyout_msg` | no |
| `ready_port` | no | `ready_port` | no |
| `receive` | no | `receive` | no |
| `futex_private_wait` | no | `futex_private_wait` | no |
| `futex_private_wake` | no | `futex_private_wake` | no |
| `timer_look` | no | `timer_look` | no |
| `timer_main` | no | `timer_main` | no |
| `kick_timer` | no | `kick_timer` | no |
| `watch_main` | no | `watch_main` | no |
| `start_watch` | no | `start_watch` | no |
| `new_task` | no | `new_task` | no |
| `init` | no | `init` | todo!() |
| `current_task` | no | `current_task` | todo!() |
| `task_create_for_spawn` | no | `task_create_for_spawn` | todo!() |
| `become_task` | no | `become_task` | todo!() |
| `task_destroy` | no | `task_destroy` | todo!() |
| `pid_of_task` | no | `pid_of_task` | todo!() |
| `task_port_name` | no | `task_port_name` | todo!() |
| `special_port_get` | no | `special_port_get` | todo!() |
| `special_port_set` | no | `special_port_set` | todo!() |
| `host_special_get` | no | `host_special_get` | todo!() |
| `host_special_set` | no | `host_special_set` | todo!() |
| `registered_get` | no | `registered_get` | todo!() |
| `registered_set` | no | `registered_set` | todo!() |
| `kobject_port` | no | `kobject_port` | todo!() |
| `kobject_destroy` | no | `kobject_destroy` | todo!() |
| `kobject_of` | no | `kobject_of` | todo!() |
| `semaphore_create` | no | `semaphore_create` | todo!() |
| `semaphore_port` | yes | `semaphore_port` | no |
| `not_a_semaphore` | yes | `not_a_semaphore` | no |
| `semaphore_destroy` | no | `semaphore_destroy` | todo!() |
| `semaphore_signal` | no | `semaphore_signal` | todo!() |
| `semaphore_wait` | no | `semaphore_wait` | todo!() |
| `eventlink_create` | no | `eventlink_create` | todo!() |
| `eventlink_port` | yes | `eventlink_port` | no |
| `eventlink_destroy` | no | `eventlink_destroy` | todo!() |
| `eventlink_associate` | no | `eventlink_associate` | todo!() |
| `eventlink_wait` | no | `eventlink_wait` | todo!() |
| `eventlink_signal` | no | `eventlink_signal` | todo!() |
| `port_allocate` | no | `port_allocate` | todo!() |
| `port_construct` | no | `port_construct` | todo!() |
| `port_destruct` | no | `port_destruct` | todo!() |
| `fixed_kobj` | no | `fixed_kobj` | no |
| `port_deallocate` | no | `port_deallocate` | todo!() |
| `port_get_refs` | no | `port_get_refs` | todo!() |
| `port_mod_refs` | no | `port_mod_refs` | todo!() |
| `port_insert_right` | no | `port_insert_right` | todo!() |
| `port_insert_member` | no | `port_insert_member` | todo!() |
| `port_extract_member` | no | `port_extract_member` | todo!() |
| `port_move_member` | no | `port_move_member` | todo!() |
| `port_type` | no | `port_type` | todo!() |
| `port_request_notification` | no | `port_request_notification` | todo!() |
| `port_get_attributes` | no | `port_get_attributes` | todo!() |
| `port_set_attributes` | no | `port_set_attributes` | todo!() |
| `port_get_context` | no | `port_get_context` | todo!() |
| `port_set_context` | no | `port_set_context` | todo!() |
| `port_is_receive` | no | `port_is_receive` | todo!() |
| `io_interest_create` | no | `io_interest_create` | todo!() |
| `io_interest_cancel` | no | `io_interest_cancel` | todo!() |
| `io_interest_notify` | no | `io_interest_notify` | todo!() |
| `kernel_send` | no | `kernel_send` | todo!() |
| `mach_msg` | no | `mach_msg` | todo!() |
| `peek` | no | `peek` | todo!() |
| `receive_into` | no | `receive_into` | todo!() |
| `set_ready_hook` | no | `set_ready_hook` | todo!() |
| `clear_ready_hook` | no | `clear_ready_hook` | todo!() |
| `mk_timer_create` | no | `mk_timer_create` | todo!() |
| `mk_timer_destroy` | no | `mk_timer_destroy` | todo!() |
| `mk_timer_arm` | no | `mk_timer_arm` | todo!() |
| `mk_timer_cancel` | no | `mk_timer_cancel` | todo!() |

ported 0 of 127

## isa_compat.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `fp_context` | no | `fp_context` | no |
| `jscvt` | no | `jscvt` | no |
| `generic_code` | no | `generic_code` | no |
| `address_pac` | no | `address_pac` | no |
| `ldapr` | no | `ldapr` | no |
| `init` | no | `init` | no |
| `host_counter` | yes | `host_counter` | no |
| `host_frequency` | yes | `host_frequency` | no |
| `emulate` | no | `emulate` | no |

ported 0 of 9

## kevent.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `is_manager` | no | `is_manager` | no |
| `queue_wake` | no | `queue_wake` | no |
| `temp_unlock` | no | `temp_unlock` | no |
| `wl_slot_hash` | no | `wl_slot_hash` | no |
| `wl_hash_rebuild` | no | `wl_hash_rebuild` | no |
| `wl_hash_find` | no | `wl_hash_find` | no |
| `wl_hash_insert` | no | `wl_hash_insert` | no |
| `ns_to_abs` | no | `ns_to_abs` | no |
| `activate` | no | `activate` | no |
| `signal_kq` | no | `signal_kq` | no |
| `port_ready` | no | `port_ready` | no |
| `set_sock_connecting` | no | `set_sock_connecting` | no |
| `is_sock_connecting` | no | `is_sock_connecting` | no |
| `epoll_events` | no | `epoll_events` | no |
| `update_epoll` | no | `update_epoll` | no |
| `epoll_main` | no | `epoll_main` | no |
| `free_knote` | no | `free_knote` | no |
| `attach_knote` | no | `attach_knote` | no |
| `detach_knote` | no | `detach_knote` | no |
| `wl_lock_owner` | no | `wl_lock_owner` | no |
| `wl_watchdog` | no | `wl_watchdog` | no |
| `timer_main` | no | `timer_main` | no |
| `proc_check` | no | `proc_check` | no |
| `proc_main` | no | `proc_main` | no |
| `start_threads` | no | `start_threads` | no |
| `kick_timers` | no | `kick_timers` | no |
| `epoll_arm` | no | `epoll_arm` | no |
| `timer_set` | no | `timer_set` | no |
| `find` | no | `find` | no |
| `drop` | no | `drop` | no |
| `record` | no | `record` | no |
| `apply` | no | `apply` | no |
| `wl_stale` | no | `wl_stale` | no |
| `produce` | no | `produce` | no |
| `collect` | no | `collect` | no |
| `kq_from_fd` | no | `kq_from_fd` | no |
| `workq_kq` | no | `workq_kq` | no |
| `load` | no | `load` | no |
| `stride` | no | `stride` | no |
| `store` | no | `store` | no |
| `reclaim_workloops` | no | `reclaim_workloops` | no |
| `find_workloop` | no | `find_workloop` | no |
| `apply_workloop` | no | `apply_workloop` | no |
| `workloop_collect` | no | `workloop_collect` | todo!() |
| `socket_connecting` | no | `socket_connecting` | todo!() |
| `fd_replaced` | no | `fd_replaced` | todo!() |
| `fd_closed` | no | `fd_closed` | todo!() |
| `reset_after_fork` | no | `reset_after_fork` | todo!() |
| `kqueue_create` | no | `kqueue_create` | todo!() |
| `workloop_ctl` | no | `workloop_ctl` | todo!() |
| `kevent` | no | `kevent` | todo!() |
| `workq_collect` | no | `workq_collect` | todo!() |
| `workq_apply` | no | `workq_apply` | todo!() |
| `workq_pending` | no | `workq_pending` | todo!() |
| `dump_state` | yes | `dump_state` | no |
| `dump_recent` | no | `dump_recent` | todo!() |

ported 0 of 56

## loader.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `cache_guest_path` | no | `cache_guest_path` | no |
| `rd` | no | `rd` | no |
| `be32` | no | `be32` | no |
| `be64` | no | `be64` | no |
| `is_cache_file` | no | `is_cache_file` | no |
| `to_host_prot` | no | `to_host_prot` | no |
| `map_cache_file` | no | `map_cache_file` | no |
| `make_dynamic_region` | no | `make_dynamic_region` | no |
| `restore_metal_compositor` | no | `restore_metal_compositor` | no |
| `restore_replaced_words` | no | `restore_replaced_words` | no |
| `set_counter_rate` | no | `set_counter_rate` | no |
| `encode_b` | no | `encode_b` | no |
| `is_safe_svc_next` | no | `is_safe_svc_next` | no |
| `alloc_trampoline_near` | no | `alloc_trampoline_near` | no |
| `emit_svc_trampoline` | no | `emit_svc_trampoline` | no |
| `patch_pages_words` | no | `patch_pages_words` | no |
| `patch_shared_cache_fast_svc` | no | `patch_shared_cache_fast_svc` | no |
| `register_file` | no | `register_file` | todo!() |
| `known_path` | no | `known_path` | todo!() |
| `shared_cache_dir` | no | `shared_cache_dir` | todo!() |
| `map_shared_cache` | no | `map_shared_cache` | todo!() |
| `reset_and_map_shared_cache` | no | `reset_and_map_shared_cache` | todo!() |
| `rewrite_tpidrro` | no | `rewrite_tpidrro` | todo!() |
| `map_macho` | yes | `map_macho` | no |
| `map_executable` | no | `map_executable` | todo!() |
| `map_dylinker` | no | `map_dylinker` | todo!() |
| `build_stack` | no | `build_stack` | todo!() |

ported 0 of 27

## log.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `g_log_full_mask` | no | `g_log_full_mask` | yes |
| `log_program` | no | `log_program` | yes |
| `log_init` | no | `log_init` | yes |
| `is_log_file` | no | `is_log_file` | yes |
| `vlogf` | no | `vlogf` | yes |
| `logf` | no | `logf` | no |
| `fatal` | no | `fatal` | no |

ported 5 of 7

## mach.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `new_port_name` | no | `new_port_name` | todo!() |
| `put` | no | `put` | no |
| `get` | no | `get` | no |
| `host_prot` | no | `host_prot` | no |
| `vm_allocate` | no | `vm_allocate` | no |
| `mach_msg2` | no | `mach_msg2` | no |
| `mach` | no | `mach` | todo!() |

ported 0 of 7

## main.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `usage` | no | `usage` | no |
| `parse_log` | no | `parse_log` | no |
| `host_rejects_syscall` | no | `host_rejects_syscall` | no |
| `main` | no | `main` | todo!() |

ported 0 of 4

## memobj.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `record_completed_remote` | no | `record_completed_remote` | no |
| `invalidate_completed_remote` | no | `invalidate_completed_remote` | no |
| `retry_completed_remote` | no | `retry_completed_remote` | no |
| `wait_remote_slot` | no | `wait_remote_slot` | no |
| `erase_slot_locked` | no | `erase_slot_locked` | no |
| `insert_slot_locked` | no | `insert_slot_locked` | no |
| `remove_overlap_locked` | no | `remove_overlap_locked` | no |
| `ensure_table` | no | `ensure_table` | no |
| `file_of` | no | `file_of` | no |
| `fd_for` | no | `fd_for` | no |
| `free_entry` | no | `free_entry` | no |
| `collect` | no | `collect` | no |
| `retain` | no | `retain` | no |
| `port_for` | no | `port_for` | no |
| `reclaim_dead_remote` | no | `reclaim_dead_remote` | no |
| `realize_remote_map` | no | `realize_remote_map` | no |
| `publish_split_remote` | no | `publish_split_remote` | no |
| `new_backing` | no | `new_backing` | no |
| `read_guest_bytes` | no | `read_guest_bytes` | no |
| `safe_copy_from_guest` | no | `safe_copy_from_guest` | no |
| `visit_maps` | no | `visit_maps` | no |
| `map_info` | no | `map_info` | no |
| `find_local_covering` | no | `find_local_covering` | no |
| `writable_cow_range` | no | `writable_cow_range` | no |
| `mapping_access_failure` | no | `mapping_access_failure` | no |
| `snapshot_prot` | no | `snapshot_prot` | no |
| `classify_copy_target` | no | `classify_copy_target` | no |
| `stage_source` | no | `stage_source` | no |
| `write_fault_reason` | no | `write_fault_reason` | no |
| `write_guest_bytes` | no | `write_guest_bytes` | no |
| `writable_now` | no | `writable_now` | no |
| `can_store` | no | `can_store` | no |
| `unwritten_copy` | no | `unwritten_copy` | no |
| `zero_refusal` | no | `zero_refusal` | no |
| `zero_refused_at` | no | `zero_refused_at` | no |
| `zero_mappings` | no | `zero_mappings` | no |
| `copy_bytes` | no | `copy_bytes` | no |
| `begin_cow_guard` | no | `begin_cow_guard` | no |
| `commit_cow_guard` | no | `commit_cow_guard` | no |
| `abort_cow_guard` | no | `abort_cow_guard` | no |
| `entry_backing_maps` | no | `entry_backing_maps` | no |
| `init` | no | `init` | todo!() |
| `port_gone` | no | `port_gone` | todo!() |
| `on_write_fault` | no | `on_write_fault` | todo!() |
| `prepare_write` | no | `prepare_write` | todo!() |
| `on_unmap` | no | `on_unmap` | todo!() |
| `on_protect` | no | `on_protect` | todo!() |
| `reset_local` | no | `reset_local` | todo!() |
| `reset_lock_after_fork` | no | `reset_lock_after_fork` | todo!() |
| `logical_prot` | no | `logical_prot` | todo!() |
| `zero` | no | `zero` | todo!() |
| `vm_copy` | no | `vm_copy` | todo!() |
| `make_entry` | no | `make_entry` | todo!() |
| `map_entry` | no | `map_entry` | todo!() |
| `share_range` | no | `share_range` | no |
| `remap` | no | `remap` | todo!() |
| `task_gone` | no | `task_gone` | todo!() |
| `map_entry_remote` | no | `map_entry_remote` | todo!() |
| `remap_remote` | no | `remap_remote` | todo!() |
| `on_remote_fault` | no | `on_remote_fault` | todo!() |

ported 0 of 60

## mig.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `routine_name` | no | `routine_name` | no |
| `arg` | no | `arg` | no |
| `ncpu` | no | `ncpu` | no |
| `memsize` | no | `memsize` | no |
| `host_info` | no | `host_info` | no |
| `task_info` | no | `task_info` | no |
| `parse` | no | `parse` | todo!() |
| `kobject` | no | `kobject` | todo!() |
| `serve` | no | `serve` | todo!() |

ported 0 of 9

## path.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `append` | no | `append` | yes |
| `pop` | no | `pop` | yes |
| `to_host` | no | `to_host` | yes |
| `set_root` | no | `set_root` | yes |
| `root` | no | `root` | yes |
| `root_len` | no | `root_len` | yes |
| `set_shm_parent` | no | `set_shm_parent` | yes |
| `shm_dir` | no | `shm_dir` | yes |
| `cwd` | no | `cwd` | yes |
| `chdir` | no | `chdir` | yes |
| `resolve` | no | `resolve` | no |
| `network_cache_link` | no | `network_cache_link` | yes |
| `publish_blob` | no | `publish_blob` | yes |
| `link_fallback` | no | `link_fallback` | yes |
| `unlink_file` | no | `unlink_file` | yes |

ported 14 of 15

## proc.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `fork_guest` | no | `fork_guest` | no |
| `self` | no | `self` | no |
| `take_task` | no | `take_task` | no |
| `discard_child` | no | `discard_child` | no |
| `set_comm` | no | `set_comm` | no |
| `note_exec` | no | `note_exec` | no |
| `by_pid` | no | `by_pid` | no |
| `adopt_persona` | no | `adopt_persona` | no |
| `by_host_pid` | no | `by_host_pid` | no |
| `only_matches` | no | `only_matches` | no |
| `guest_env` | no | `guest_env` | no |
| `copy_strings` | no | `copy_strings` | no |
| `wait_status_to_darwin` | no | `wait_status_to_darwin` | no |
| `darwin_signal_to_linux` | no | `darwin_signal_to_linux` | todo!() |
| `linux_signal_to_darwin` | no | `linux_signal_to_darwin` | todo!() |
| `shared_slot` | no | `shared_slot` | todo!() |
| `init_first` | no | `init_first` | todo!() |
| `self_pid` | no | `self_pid` | todo!() |
| `events_word` | no | `events_word` | todo!() |
| `event_state` | no | `event_state` | todo!() |
| `task_of_pid` | no | `task_of_pid` | todo!() |
| `exec_image` | no | `exec_image` | todo!() |
| `on_exit` | no | `on_exit` | todo!() |
| `memorystatus_level` | no | `memorystatus_level` | todo!() |
| `protected_daemon` | no | `protected_daemon` | no |
| `shed_under_pressure` | no | `shed_under_pressure` | no |
| `poll_children` | no | `poll_children` | todo!() |
| `posix_spawn` | no | `posix_spawn` | todo!() |
| `fork` | no | `fork` | todo!() |
| `execve` | no | `execve` | todo!() |
| `assumed` | yes | `assumed` | no |
| `cred` | no | `cred` | todo!() |
| `assumed_identity` | no | `assumed_identity` | todo!() |
| `assume_identity` | no | `assume_identity` | todo!() |
| `set_sandboxed` | no | `set_sandboxed` | todo!() |
| `sandboxed` | no | `sandboxed` | todo!() |
| `set_container` | no | `set_container` | todo!() |
| `container_of_pid` | no | `container_of_pid` | todo!() |
| `persona_of_pid` | no | `persona_of_pid` | todo!() |
| `asid` | no | `asid` | todo!() |
| `set_asid` | no | `set_asid` | todo!() |
| `asid_of_pid` | no | `asid_of_pid` | todo!() |
| `cred_of_pid` | no | `cred_of_pid` | todo!() |
| `host_pids` | no | `host_pids` | todo!() |
| `host_pid_of` | no | `host_pid_of` | todo!() |
| `setsid` | no | `setsid` | todo!() |
| `getsid` | no | `getsid` | todo!() |
| `setpgid` | no | `setpgid` | todo!() |
| `getpgid` | no | `getpgid` | todo!() |
| `pgid_of` | no | `pgid_of` | todo!() |
| `host_pgid_of_guest` | no | `host_pgid_of_guest` | todo!() |
| `guest_pgid_of_host` | no | `guest_pgid_of_host` | todo!() |
| `guest_pid_of` | no | `guest_pid_of` | todo!() |
| `wait4` | no | `wait4` | todo!() |
| `kill` | no | `kill` | todo!() |
| `path_of` | no | `path_of` | todo!() |
| `ppid_of` | no | `ppid_of` | todo!() |
| `info_of_pid` | no | `info_of_pid` | todo!() |
| `getppid` | no | `getppid` | todo!() |
| `suspend_resume` | no | `suspend_resume` | todo!() |
| `task_suspend_resume` | no | `task_suspend_resume` | todo!() |

ported 0 of 61

## shm.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `class_of` | no | `class_of` | yes |
| `ticks` | no | `ticks` | yes |
| `tick_rate` | no | `tick_rate` | yes |
| `thread_alive` | no | `thread_alive` | yes |
| `Lock::lock` | no | `lock` | yes |
| `Lock::unlock` | no | `unlock` | yes |
| `futex_wake_one` | no | `futex_wake_one` | yes |
| `futex_wake_all` | no | `futex_wake_all` | yes |
| `wake_all` | no | `wake_all` | yes |
| `wait` | no | `wait` | yes |
| `init` | no | `init` | yes |
| `alloc` | no | `alloc` | yes |
| `zero` | no | `zero` | yes |
| `free` | no | `free` | yes |

ported 14 of 14

## signals.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `create_host_thread` | no | `create_host_thread` | todo!() |
| `dump_signal_mask` | yes | `dump_signal_mask` | no |
| `thread_gone` | no | `thread_gone` | no |
| `take_retired` | no | `take_retired` | no |
| `live_add` | no | `live_add` | no |
| `live_remove` | no | `live_remove` | no |
| `live_find` | no | `live_find` | no |
| `futex` | no | `futex` | no |
| `load` | no | `load` | no |
| `park` | no | `park` | no |
| `call_enter` | no | `call_enter` | no |
| `call_leave` | no | `call_leave` | no |
| `stop_if_suspended` | no | `stop_if_suspended` | todo!() |
| `thread_suspend_port` | no | `thread_suspend_port` | todo!() |
| `thread_resume_port` | no | `thread_resume_port` | todo!() |
| `thread_get_state_port` | no | `thread_get_state_port` | todo!() |
| `thread_retire` | no | `thread_retire` | todo!() |
| `threads_retired_reset` | no | `threads_retired_reset` | todo!() |
| `thread_prepare` | no | `thread_prepare` | todo!() |
| `current_thread` | no | `current_thread` | todo!() |
| `log_guest_frames` | no | `log_guest_frames` | todo!() |
| `read_guest` | no | `read_guest` | no |
| `read_guest_string` | no | `read_guest_string` | no |
| `log_crash_messages` | no | `log_crash_messages` | todo!() |
| `poke` | no | `poke` | no |
| `is_branch` | no | `is_branch` | no |
| `probe_hit` | no | `probe_hit` | no |
| `crash_report` | no | `crash_report` | no |
| `emulate_sysreg` | no | `emulate_sysreg` | no |
| `dump_guest_threads` | no | `dump_guest_threads` | no |
| `idroid_thread_host_for_enter` | no | `idroid_thread_host_for_enter` | todo!() |
| `idroid_fast_svc_dispatch` | no | `idroid_fast_svc_dispatch` | todo!() |
| `idroid_signal_dispatch` | no | `idroid_signal_dispatch` | todo!() |
| `probe_add` | no | `probe_add` | todo!() |
| `probes_enable` | no | `probes_enable` | todo!() |
| `probe_tick` | no | `probe_tick` | todo!() |
| `poke_add` | no | `poke_add` | todo!() |
| `probes_arm` | no | `probes_arm` | todo!() |
| `install_signal_handlers` | no | `install_signal_handlers` | todo!() |
| `install_seccomp` | no | `install_seccomp` | todo!() |

ported 0 of 40

## threads.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `futex` | no | `futex` | yes |
| `host_thread_main` | no | `host_thread_main` | yes |
| `is_constrained` | no | `is_constrained` | yes |
| `upcall_from_priority` | no | `upcall_from_priority` | yes |
| `wq_regs` | no | `wq_regs` | yes |
| `new_worker` | no | `new_worker` | yes |
| `start_worker` | no | `start_worker` | yes |
| `worker_of` | no | `worker_of` | yes |
| `park_until_request` | no | `park_until_request` | yes |
| `wq_start_regs` | no | `wq_start_regs` | yes |
| `restart` | no | `restart` | yes |
| `park_worker` | no | `park_worker` | yes |
| `workloop_request` | no | `workloop_request` | yes |
| `reset_after_fork` | no | `reset_after_fork` | yes |
| `kill_others` | no | `kill_others` | yes |
| `kevent_request` | no | `kevent_request` | yes |
| `spawn` | no | `spawn` | yes |
| `bsdthread_create` | no | `bsdthread_create` | yes |
| `bsdthread_terminate` | no | `bsdthread_terminate` | yes |
| `workq_kernreturn` | no | `workq_kernreturn` | yes |

ported 20 of 20

## torch.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `refresh_has_writable_dev_locked` | no | `refresh_has_writable_dev_locked` | no |
| `request_from` | no | `request_from` | no |
| `release_owner` | no | `release_owner` | no |
| `status_watch_main` | no | `status_watch_main` | no |
| `send_status_if_newer` | no | `send_status_if_newer` | no |
| `device_main` | no | `device_main` | no |
| `init` | no | `init` | no |
| `valid_status` | no | `valid_status` | no |
| `valid_request` | no | `valid_request` | no |
| `set_bridge_enabled` | no | `set_bridge_enabled` | no |
| `report_status` | no | `report_status` | no |
| `report_disconnect` | no | `report_disconnect` | no |
| `current_status` | no | `current_status` | no |
| `request` | no | `request` | no |
| `on_process_exit` | no | `on_process_exit` | no |
| `release_process` | no | `release_process` | no |
| `desired` | no | `desired` | no |
| `cmd_generation` | no | `cmd_generation` | no |
| `wake_cmd_watchers` | no | `wake_cmd_watchers` | no |
| `open_device` | no | `open_device` | no |
| `is_inherited_writable` | no | `is_inherited_writable` | no |
| `is_writable_fd` | no | `is_writable_fd` | no |
| `before_fork` | no | `before_fork` | no |
| `after_fork` | no | `after_fork` | no |

ported 0 of 24

## trap.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `log_frames` | no | `log_frames` | yes |
| `bsd_name` | no | `bsd_name` | yes |
| `mach_name` | no | `mach_name` | yes |
| `dispatch` | no | `dispatch` | yes |
| `guest_crashed` | no | `guest_crashed` | yes |

ported 5 of 5

## vm.cpp

| C++ definition | Static | Rust fn | Status |
| --- | --- | --- | --- |
| `overlaps_ro_cache` | no | `overlaps_ro_cache` | no |
| `any_used` | no | `any_used` | no |
| `first_used_in_range` | no | `first_used_in_range` | no |
| `set_range_bits` | no | `set_range_bits` | no |
| `set_range` | no | `set_range` | no |
| `clear_outside_nesting` | no | `clear_outside_nesting` | no |
| `reserve_all` | no | `reserve_all` | todo!() |
| `reset` | no | `reset` | todo!() |
| `reset_keeping` | no | `reset_keeping` | todo!() |
| `set_ro_cache_ranges` | no | `set_ro_cache_ranges` | todo!() |
| `note_ro_cache_write` | no | `note_ro_cache_write` | todo!() |
| `ro_cache_dirty` | no | `ro_cache_dirty` | todo!() |
| `clear_ro_cache_dirty` | no | `clear_ro_cache_dirty` | todo!() |
| `mark` | no | `mark` | todo!() |
| `is_free` | no | `is_free` | todo!() |
| `allocate` | no | `allocate` | todo!() |
| `release` | no | `release` | todo!() |
| `is_heap_tag` | no | `is_heap_tag` | todo!() |
| `map_anon` | no | `map_anon` | todo!() |
| `protect` | no | `protect` | todo!() |
| `deallocate` | no | `deallocate` | todo!() |
| `write_code` | no | `write_code` | todo!() |
| `monotonic_ns` | no | `monotonic_ns` | no |
| `make_shareable` | no | `make_shareable` | todo!() |
| `share_at` | no | `share_at` | todo!() |
| `write_held` | no | `write_held` | todo!() |

ported 0 of 26

Overall ported 85 of 898
