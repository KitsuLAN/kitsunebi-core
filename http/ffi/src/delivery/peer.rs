// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use kitsunebi_http::{
    PeerOptions, PeerReport, PeerRoute,
    scan::{Extent, MetadataCost},
};

release!(kn_delivery_peer_free, PeerRoute);

#[unsafe(no_mangle)]
unsafe extern "C" fn kn_delivery_peer_prepare(
    session: Option<&Session>,
    target: Object,
    options: Option<&PeerOptions>,
    addr: *const c_char,
    ranges: *const Extent,
    count: usize,
    bps: u64,
    latency_us: u64,
    cost: Out<'_, MetadataCost>,
    out: Out<'_, *mut PeerRoute>,
) -> Status {
    handle(out, || {
        let cost = cost.ok_or(Error::Invalid)?.write(MetadataCost::default());
        let addr = unsafe { string(addr)? }
            .parse()
            .map_err(|_| Error::Invalid)?;
        session.ok_or(Error::Invalid)?.prepare_peer_route(
            target.into(),
            *options.ok_or(Error::Invalid)?,
            addr,
            unsafe { array(ranges, count)? },
            bps,
            latency_us,
            cost,
        )
    })
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_peer_report(
    peer: Option<&PeerRoute>,
    out: Out<'_, PeerReport>,
) -> Status {
    output(out, || Ok(peer.ok_or(Error::Invalid)?.report()))
}
#[unsafe(no_mangle)]
extern "C" fn kn_delivery_peer_input(peer: Option<&PeerRoute>, out: Out<'_, Input>) -> Status {
    output(out, || {
        Ok(Input {
            kind: 4,
            ranges: ptr::null(),
            count: 0,
            data: ptr::from_ref(peer.ok_or(Error::Invalid)?).cast(),
            outboard: ptr::null(),
            install: ptr::null(),
            scratch: ptr::null(),
            disk_read: 0,
            seeks: 0,
        })
    })
}
