//! nftables through netlink (Linux): the exit node's NAT table, written
//! as one atomic batch, as `nft -f` does, without the `nft` program.
//!
//! The table, in `nft` syntax:
//!
//! ```text
//! table inet tailconnect-ssh-exit {
//!     chain postrouting {
//!         type nat hook postrouting priority srcnat; policy accept;
//!         iifname "tcs0" oifname != "tcs0" masquerade
//!     }
//!     chain forward {
//!         type filter hook forward priority filter; policy accept;
//!         iifname "tcs0" accept
//!         oifname "tcs0" ct state established,related accept
//!     }
//! }
//! ```

use std::io;

use super::netlink::{Socket, align, attrs, nl_error};

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_GETCHAIN: u16 = 4;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_GETRULE: u16 = 7;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;

/// Address families (nfproto).
pub const INET: u8 = 1;
pub const IPV4: u8 = 2;
pub const IPV6: u8 = 10;

const NF_ACCEPT: u32 = 1;
const NF_DROP: u32 = 0;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_POST_ROUTING: u32 = 4;
/// Priorities: `srcnat` and `filter`.
const PRI_SRCNAT: i32 = 100;
const PRI_FILTER: i32 = 0;

const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_CT_STATE: u32 = 0;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
/// ct state bits: established (1 << IP_CT_ESTABLISHED), related (1 << IP_CT_RELATED).
const CT_ESTABLISHED_RELATED: u32 = (1 << 1) | (1 << 2);

// Attributes.
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

/// Interface names are compared as IFNAMSIZ bytes.
const IFNAMSIZ: usize = 16;

// ---- encoding ----

fn attr(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(align(4 + data.len()));
    b.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    b.extend_from_slice(&ty.to_ne_bytes());
    b.extend_from_slice(data);
    b.resize(align(b.len()), 0);
    b
}

fn nest(ty: u16, parts: &[Vec<u8>]) -> Vec<u8> {
    attr(ty | NLA_F_NESTED, &parts.concat())
}

/// A NUL-terminated string.
fn string(ty: u16, s: &str) -> Vec<u8> {
    let mut d = s.as_bytes().to_vec();
    d.push(0);
    attr(ty, &d)
}

/// nftables' numbers are big-endian.
fn be32(ty: u16, v: u32) -> Vec<u8> {
    attr(ty, &v.to_be_bytes())
}

fn expr(name: &str, data: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = vec![string(NFTA_EXPR_NAME, name)];
    if !data.is_empty() {
        parts.push(nest(NFTA_EXPR_DATA, data));
    }
    nest(NFTA_LIST_ELEM, &parts)
}

/// `meta iifname`/`oifname` into register 1.
fn meta(key: u32) -> Vec<u8> {
    expr("meta", &[be32(2 /* KEY */, key), be32(1 /* DREG */, NFT_REG_1)])
}

/// Compare register 1 with `value`.
fn cmp(op: u32, value: &[u8]) -> Vec<u8> {
    expr(
        "cmp",
        &[
            be32(1 /* SREG */, NFT_REG_1),
            be32(2 /* OP */, op),
            nest(3 /* DATA */, &[attr(NFTA_DATA_VALUE, value)]),
        ],
    )
}

fn ifname(name: &str) -> Vec<u8> {
    let mut b = name.as_bytes().to_vec();
    b.resize(IFNAMSIZ, 0);
    b
}

fn accept() -> Vec<u8> {
    expr(
        "immediate",
        &[
            be32(1 /* DREG */, NFT_REG_VERDICT),
            nest(
                2, /* DATA */
                &[nest(NFTA_DATA_VERDICT, &[be32(NFTA_VERDICT_CODE, NF_ACCEPT)])],
            ),
        ],
    )
}

/// `ct state established,related`: load, mask, compare with zero.
fn ct_established() -> Vec<Vec<u8>> {
    vec![
        expr("ct", &[be32(2 /* KEY */, NFT_CT_STATE), be32(1 /* DREG */, NFT_REG_1)]),
        expr(
            "bitwise",
            &[
                be32(1 /* SREG */, NFT_REG_1),
                be32(2 /* DREG */, NFT_REG_1),
                be32(3 /* LEN */, 4),
                nest(
                    4, /* MASK */
                    &[attr(NFTA_DATA_VALUE, &CT_ESTABLISHED_RELATED.to_ne_bytes())],
                ),
                nest(5 /* XOR */, &[attr(NFTA_DATA_VALUE, &[0; 4])]),
            ],
        ),
        cmp(NFT_CMP_NEQ, &[0; 4]),
    ]
}

/// One netfilter message: header, nfgenmsg, attributes.
fn msg(ty: u16, flags: u16, seq: u32, family: u8, res_id: u16, body: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[4..6].copy_from_slice(&ty.to_ne_bytes());
    b[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    // struct nfgenmsg: family, version (0), res_id (big-endian).
    b.extend_from_slice(&[family, 0]);
    b.extend_from_slice(&res_id.to_be_bytes());
    for a in body {
        b.extend_from_slice(a);
    }
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&len.to_ne_bytes());
    b
}

fn nft_type(m: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | m
}

/// Send `ops` (type, flags, family, attributes) as one transaction: all
/// of them happen, or none.
fn batch(ops: Vec<(u16, u16, u8, Vec<Vec<u8>>)>) -> io::Result<()> {
    let s = Socket::open_proto(libc::NETLINK_NETFILTER)?;
    let mut buf = msg(NFNL_MSG_BATCH_BEGIN, 0, 0, 0, NFNL_SUBSYS_NFTABLES, &[]);
    let n = ops.len() as u32;
    for (i, (ty, flags, family, body)) in ops.into_iter().enumerate() {
        buf.extend(msg(nft_type(ty), flags | NLM_F_ACK, i as u32 + 1, family, 0, &body));
    }
    buf.extend(msg(NFNL_MSG_BATCH_END, 0, n + 1, 0, NFNL_SUBSYS_NFTABLES, &[]));
    s.send(&buf)?;
    // An acknowledgement for each; the first error stops it. An error for
    // the batch itself (seq 0: a kernel without nf_tables) ends it too,
    // instead of waiting for acknowledgements that won't come.
    let mut acked = 0;
    while acked < n {
        for r in s.recv()? {
            if r.ty == NLMSG_ERROR {
                nl_error(&r.data)?;
                if (1..=n).contains(&r.seq) {
                    acked += 1;
                }
            }
        }
    }
    Ok(())
}

/// A dump: the attributes (after nfgenmsg) of each message.
fn dump(m: u16, family: u8) -> io::Result<Vec<Vec<u8>>> {
    let s = Socket::open_proto(libc::NETLINK_NETFILTER)?;
    s.send(&msg(nft_type(m), NLM_F_DUMP, 1, family, 0, &[]))?;
    let mut out = Vec::new();
    loop {
        for r in s.recv()? {
            match r.ty {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR => {
                    nl_error(&r.data)?;
                    return Ok(out);
                }
                _ => out.push(r.data),
            }
        }
    }
}

// ---- the exit node's table ----

fn table_name(name: &str) -> Vec<Vec<u8>> {
    vec![string(NFTA_TABLE_NAME, name)]
}

/// Create the NAT table for traffic from `tun` (replacing an older one).
pub fn add_exit_table(name: &str, tun: &str) -> io::Result<()> {
    let _ = delete_table(name);
    let chain = |chain: &str, kind: &str, hook: u32, prio: i32| {
        vec![
            string(NFTA_CHAIN_TABLE, name),
            string(NFTA_CHAIN_NAME, chain),
            nest(
                NFTA_CHAIN_HOOK,
                &[be32(NFTA_HOOK_HOOKNUM, hook), be32(NFTA_HOOK_PRIORITY, prio as u32)],
            ),
            be32(NFTA_CHAIN_POLICY, NF_ACCEPT),
            string(NFTA_CHAIN_TYPE, kind),
        ]
    };
    let rule = |chain: &str, exprs: Vec<Vec<u8>>| {
        vec![
            string(NFTA_RULE_TABLE, name),
            string(NFTA_RULE_CHAIN, chain),
            nest(NFTA_RULE_EXPRESSIONS, &exprs),
        ]
    };
    let t = ifname(tun);
    let new = NLM_F_CREATE;
    batch(vec![
        (NFT_MSG_NEWTABLE, new, INET, table_name(name)),
        (
            NFT_MSG_NEWCHAIN,
            new,
            INET,
            chain("postrouting", "nat", NF_INET_POST_ROUTING, PRI_SRCNAT),
        ),
        (
            NFT_MSG_NEWCHAIN,
            new,
            INET,
            chain("forward", "filter", NF_INET_FORWARD, PRI_FILTER),
        ),
        // iifname tun oifname != tun masquerade
        (
            NFT_MSG_NEWRULE,
            new | NLM_F_APPEND,
            INET,
            rule(
                "postrouting",
                vec![
                    meta(NFT_META_IIFNAME),
                    cmp(NFT_CMP_EQ, &t),
                    meta(NFT_META_OIFNAME),
                    cmp(NFT_CMP_NEQ, &t),
                    expr("masq", &[]),
                ],
            ),
        ),
        // iifname tun accept
        (
            NFT_MSG_NEWRULE,
            new | NLM_F_APPEND,
            INET,
            rule("forward", vec![meta(NFT_META_IIFNAME), cmp(NFT_CMP_EQ, &t), accept()]),
        ),
        // oifname tun ct state established,related accept
        (
            NFT_MSG_NEWRULE,
            new | NLM_F_APPEND,
            INET,
            rule(
                "forward",
                [
                    vec![meta(NFT_META_OIFNAME), cmp(NFT_CMP_EQ, &t)],
                    ct_established(),
                    vec![accept()],
                ]
                .concat(),
            ),
        ),
    ])
}

/// Delete the table `name` (family inet). Fails if it isn't there.
pub fn delete_table(name: &str) -> io::Result<()> {
    batch(vec![(NFT_MSG_DELTABLE, 0, INET, table_name(name))])
}

/// Does a forward base chain of `family` drop by default (iptables-nft's
/// `-P FORWARD DROP`, as ufw and Docker set)?
pub fn forward_drops(family: u8) -> io::Result<bool> {
    Ok(dump(NFT_MSG_GETCHAIN, family)?.iter().any(|d| {
        let a = attrs(d, 4);
        let hook = a
            .iter()
            .find(|(t, _)| *t == NFTA_CHAIN_HOOK)
            .map(|(_, h)| attrs(h, 0))
            .and_then(|h| h.iter().find(|(t, _)| *t == NFTA_HOOK_HOOKNUM).map(|(_, v)| be(v)));
        let policy = a.iter().find(|(t, _)| *t == NFTA_CHAIN_POLICY).map(|(_, v)| be(v));
        hook == Some(NF_INET_FORWARD) && policy == Some(NF_DROP)
    }))
}

/// Is there a rule of `family` that mentions `tag` (iptables-nft keeps a
/// rule's comment in it)?
pub fn rules_mention(family: u8, tag: &str) -> io::Result<bool> {
    let tag = tag.as_bytes();
    Ok(dump(NFT_MSG_GETRULE, family)?
        .iter()
        .any(|d| d.windows(tag.len()).any(|w| w == tag)))
}

fn be(v: &[u8]) -> u32 {
    v.get(..4)
        .map_or(u32::MAX, |b| u32::from_be_bytes(b.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_nest_and_pad() {
        let a = nest(4, &[string(1, "abc"), be32(2, 1)]);
        // 4 + (4+4) + (4+4)
        assert_eq!(a.len(), 20);
        assert_eq!(u16::from_ne_bytes([a[2], a[3]]), 4 | NLA_F_NESTED);
        let inner = attrs(&a[4..], 0);
        assert_eq!(inner[0], (1, &b"abc\0"[..]));
        assert_eq!(be(inner[1].1), 1);
    }

    #[test]
    fn interface_names_are_padded() {
        assert_eq!(ifname("tcs0").len(), IFNAMSIZ);
        assert_eq!(&ifname("tcs0")[..5], b"tcs0\0");
    }
}
