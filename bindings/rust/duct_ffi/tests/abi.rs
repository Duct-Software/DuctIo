// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
use duct_ffi as ffi;
use std::ffi::{CStr, CString};
use std::mem::{align_of, offset_of, size_of};

fn assert_type_layout<T>(c_name: &str) {
    let cname = CString::new(c_name).unwrap();
    let info = unsafe { ffi::duct_ffi_type_find(cname.as_ptr()) };
    assert!(!info.is_null(), "missing ABI type descriptor for {c_name}");
    let info = unsafe { &*info };
    assert_eq!(size_of::<T>(), info.size, "size mismatch for {c_name}");
    assert_eq!(align_of::<T>(), info.align, "align mismatch for {c_name}");
}

fn assert_field_offset(type_name: &str, field_name: &str, rust_off: usize, rust_sz: usize) {
    let ctype = CString::new(type_name).unwrap();
    let cfield = CString::new(field_name).unwrap();
    let info = unsafe { ffi::duct_ffi_field_find(ctype.as_ptr(), cfield.as_ptr()) };
    assert!(!info.is_null(), "missing ABI field descriptor {type_name}.{field_name}");
    let info = unsafe { &*info };
    assert_eq!(rust_off, info.offset, "offset mismatch {type_name}.{field_name}");
    assert_eq!(rust_sz, info.size, "size mismatch {type_name}.{field_name}");
}

fn assert_uconst(name: &str, expected: u64) {
    let cname = CString::new(name).unwrap();
    let info = unsafe { ffi::duct_ffi_const_find(cname.as_ptr()) };
    assert!(!info.is_null(), "missing ABI constant {name}");
    let info = unsafe { &*info };
    assert!(!info.is_signed, "expected unsigned constant {name}");
    assert_eq!(expected, info.uval, "value mismatch for {name}");
}

fn assert_sconst(name: &str, expected: i64) {
    let cname = CString::new(name).unwrap();
    let info = unsafe { ffi::duct_ffi_const_find(cname.as_ptr()) };
    assert!(!info.is_null(), "missing ABI constant {name}");
    let info = unsafe { &*info };
    assert!(info.is_signed, "expected signed constant {name}");
    assert_eq!(expected, info.sval, "value mismatch for {name}");
}

#[test]
fn abi_types_and_fields_match_compiled_c() {
    unsafe {
        assert_eq!(ffi::duct_ffi_abi_version(), ffi::duct_ffi_version_word);
        assert_ne!(ffi::duct_ffi_type_count(), 0);
        assert_ne!(ffi::duct_ffi_field_count(), 0);
        assert_ne!(ffi::duct_ffi_const_count(), 0);
    }

    assert_type_layout::<ffi::duct_sock_t>("duct_sock_t");
    assert_type_layout::<ffi::duct_handle_t>("duct_handle_t");
    assert_type_layout::<ffi::duct_conn_id_t>("duct_conn_id_t");
    assert_type_layout::<ffi::duct_stream_id_t>("duct_stream_id_t");
    assert_type_layout::<ffi::duct_timer_id_t>("duct_timer_id_t");
    assert_type_layout::<ffi::duct_view_u8>("duct_view_u8");
    assert_type_layout::<ffi::duct_view_cu8>("duct_view_cu8");
    assert_type_layout::<ffi::duct_frame_t>("duct_frame_t");
    assert_type_layout::<ffi::duct_inter_pkt_t>("duct_inter_pkt_t");
    assert_type_layout::<ffi::duct_inter_batch_t>("duct_inter_batch_t");
    assert_type_layout::<ffi::duct_peer_t>("duct_peer_t");
    assert_type_layout::<ffi::duct_host_cfg_t>("duct_host_cfg_t");
    assert_type_layout::<ffi::duct_engine_cfg_t>("duct_engine_cfg_t");
    assert_type_layout::<ffi::duct_proto_cfg_t>("duct_proto_cfg_t");
    assert_type_layout::<ffi::duct_response_t>("duct_response_t");
    assert_type_layout::<ffi::duct_send_done_info_t>("duct_send_done_info_t");
    assert_type_layout::<ffi::duct_conn_counters_t>("duct_conn_counters_t");
    assert_type_layout::<ffi::duct_rt_stats_t>("duct_rt_stats_t");
    assert_type_layout::<ffi::duct_wire_t>("duct_wire_t");
    assert_type_layout::<ffi::duct_result_t>("duct_result_t");
    assert_type_layout::<ffi::duct_xport_t>("duct_xport_t");
    assert_type_layout::<ffi::duct_send_flags_t>("duct_send_flags_t");
    assert_type_layout::<ffi::duct_close_target_t>("duct_close_target_t");
    assert_type_layout::<ffi::duct_close_reason_t>("duct_close_reason_t");
    assert_type_layout::<ffi::duct_seal_role_t>("duct_seal_role_t");
    assert_type_layout::<ffi::duct_seal_framing_t>("duct_seal_framing_t");
    assert_type_layout::<ffi::duct_seal_engine_vtbl_t>("duct_seal_engine_vtbl_t");
    assert_type_layout::<ffi::duct_sealed_wire_cfg_t>("duct_sealed_wire_cfg_t");
    assert_type_layout::<ffi::duct_seal_mux_entry_t>("duct_seal_mux_entry_t");
    assert_type_layout::<ffi::duct_seal_mux_cfg_t>("duct_seal_mux_cfg_t");
    assert_type_layout::<ffi::duct_crypto_hash_t>("duct_crypto_hash_t");
    assert_type_layout::<ffi::duct_crypto_aead_t>("duct_crypto_aead_t");
    assert_type_layout::<ffi::duct_crypto_kex_t>("duct_crypto_kex_t");
    assert_type_layout::<ffi::duct_crypto_sig_t>("duct_crypto_sig_t");
    assert_type_layout::<ffi::duct_frag_rx_t>("duct_frag_rx_t");
    assert_type_layout::<ffi::duct_frag_tx_t>("duct_frag_tx_t");
    assert_type_layout::<ffi::duct_dgram_replay_t>("duct_dgram_replay_t");
    assert_type_layout::<ffi::duct_stream_chunk_rx_t>("duct_stream_chunk_rx_t");
    assert_type_layout::<ffi::duct_noise_insn_t>("duct_noise_insn_t");
    assert_type_layout::<ffi::duct_noise_slot_spec_t>("duct_noise_slot_spec_t");
    assert_type_layout::<ffi::duct_noise_prog_t>("duct_noise_prog_t");
    assert_type_layout::<ffi::duct_noise_static_slot_t>("duct_noise_static_slot_t");
    assert_type_layout::<ffi::duct_noise_hs_codec_t>("duct_noise_hs_codec_t");
    assert_type_layout::<ffi::duct_noise_tp_codec_t>("duct_noise_tp_codec_t");
    assert_type_layout::<ffi::duct_noise_tp_io_info_t>("duct_noise_tp_io_info_t");
    assert_type_layout::<ffi::duct_noise_suite_t>("duct_noise_suite_t");
    assert_type_layout::<ffi::duct_noise_cfg_t>("duct_noise_cfg_t");
    assert_type_layout::<ffi::duct_noise_diag_t>("duct_noise_diag_t");
    assert_type_layout::<ffi::duct_noise_resolved_t>("duct_noise_resolved_t");

    assert_field_offset(
        "duct_proto_cfg_t",
        "on_frame",
        offset_of!(ffi::duct_proto_cfg_t, on_frame),
        size_of::<*const ()>(),
    );
    assert_field_offset(
        "duct_response_t",
        "payload",
        offset_of!(ffi::duct_response_t, payload),
        size_of::<ffi::duct_view_u8>(),
    );
    assert_field_offset(
        "duct_response_t",
        "control",
        offset_of!(ffi::duct_response_t, control),
        size_of_field_response_control(),
    );
    assert_field_offset(
        "duct_noise_cfg_t",
        "peer_psk",
        offset_of!(ffi::duct_noise_cfg_t, peer_psk),
        size_of::<*const ()>(),
    );
    assert_field_offset(
        "duct_noise_cfg_t",
        "hello",
        offset_of!(ffi::duct_noise_cfg_t, hello),
        size_of::<ffi::duct_view_cu8>(),
    );

    assert_sconst("rc_ok", ffi::duct_result_rc_ok as i64);
    assert_sconst("rc_drop", ffi::duct_result_rc_drop as i64);
    assert_sconst("rc_invalid_arg", ffi::duct_result_rc_invalid_arg as i64);
    #[cfg(windows)]
    assert_uconst("duct_sock_bad", ffi::duct_sock_bad as u64);
    #[cfg(not(windows))]
    assert_sconst("duct_sock_bad", ffi::duct_sock_bad as i64);
    assert_uconst("x_tcp", ffi::duct_xport_x_tcp as u64);
    assert_uconst("fl_send_owned", ffi::duct_send_flags_fl_send_owned as u64);
    assert_uconst("seal_role_initiator", ffi::duct_seal_role_seal_role_initiator as u64);
    assert_uconst("seal_role_responder", ffi::duct_seal_role_seal_role_responder as u64);
    assert_uconst("seal_framing_stream", ffi::duct_seal_framing_seal_framing_stream as u64);
    assert_uconst("seal_framing_datagram", ffi::duct_seal_framing_seal_framing_datagram as u64);
    assert_uconst("duct_seal_lead_size", ffi::duct_seal_lead_size as u64);
    assert_uconst("duct_session_max_timer_keys", ffi::duct_session_max_timer_keys as u64);
    assert_uconst("duct_noise_max_kex_slots", ffi::duct_noise_max_kex_slots as u64);
    assert_uconst("duct_noise_max_psk_slots", ffi::duct_noise_max_psk_slots as u64);
    assert_type_layout::<ffi::duct_ffi_flags_t>("duct_ffi_flags_t");
    assert_eq!(ffi::duct_ffi_flags_fl_ffi_none, 0);
}

fn size_of_field_response_control() -> usize {
    let r = ffi::duct_response_t::default();
    size_of_val(&r.control)
}

#[test]
fn ffi_alloc_secret_and_noise_helpers_work() {
    unsafe {
        let count = ffi::duct_ffi_type_count();
        for i in 0..count {
            let info = &*ffi::duct_ffi_type_at(i);
            assert!(!CStr::from_ptr(info.name).to_str().unwrap().is_empty());
            assert!(info.size > 0);
        }

        let sec = ffi::duct_ffi_new_secret(64) as *mut u8;
        assert!(!sec.is_null());
        assert_eq!(ffi::duct_ffi_byte_len(sec.cast()), 64);
        assert_eq!(ffi::duct_ffi_try_share(sec.cast()), sec.cast());
        ffi::duct_ffi_del(sec.cast());
        std::ptr::write_bytes(sec, 0xA5, 64);
        ffi::duct_ffi_secure_zero(sec.cast(), 64);
        assert_eq!(*sec, 0);
        ffi::duct_ffi_del(sec.cast());

        let ok_name = CStr::from_ptr(ffi::duct_ffi_result_name(ffi::duct_result_rc_ok))
            .to_str()
            .unwrap();
        assert_eq!(ok_name, "rc_ok");

        let insn = ffi::duct_ffi_noise_op_if(
            ffi::duct_noise_pred_mode_noise_pred_have_rem,
            2,
            ffi::duct_noise_op_noise_op_dh,
            0,
            1,
        );
        assert_eq!(insn.op, ffi::duct_noise_op_noise_op_dh);
        assert_eq!(insn.a, 0);
        assert_eq!(insn.b, 1);
        assert_eq!(
            insn.pred,
            ffi::duct_ffi_noise_pred(ffi::duct_noise_pred_mode_noise_pred_have_rem, 2)
        );
    }
}
