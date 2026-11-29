// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
//! Minimal local I/O example using `DuctEngine`, `DuctProto`, and `DuctHandler`.

use ductio::{DuctEngine, DuctFrameAction, DuctFrameCtx, DuctHandler, DuctProto, DuctSession};
use std::{net::SocketAddr, sync::Arc, time::Duration};

struct Echo;

impl DuctHandler for Echo {
    fn on_frame(&self, _session: DuctSession, ctx: &DuctFrameCtx<'_>) -> DuctFrameAction {
        DuctFrameAction::Accept(Some(ctx.payload.to_vec()))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = DuctEngine::launch(1, 1)?;
    let proto = engine.add_proto(DuctProto::plain("tcp-echo", 0, Arc::new(Echo))?);
    let addr: SocketAddr = "127.0.0.1:0".parse()?;
    let port = engine.listen_tcp(proto, addr)?;
    println!("echo listening at 127.0.0.1:{port} for 30 seconds");
    std::thread::sleep(Duration::from_secs(30));
    engine.stop()?;
    Ok(())
}
