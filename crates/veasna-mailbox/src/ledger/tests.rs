use super::*;
use crate::reputation::{make_endorsement, make_profile, sign};

const OWNER: [u8; 32] = [0x55; 32];
const R1: [u8; 32] = [0x31; 32];
const R2: [u8; 32] = [0x32; 32];
const R3: [u8; 32] = [0x33; 32];
const T0: i64 = 1_765_000_000_000;
const DAY_MS: i64 = 86_400_000;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    crate::ed::public(s)
}

fn ledger() -> Ledger {
    let mut l = Ledger::new();
    l.issuers.insert(pk(&OWNER));
    l.relays = vec![pk(&R1), pk(&R2), pk(&R3)];
    l
}

fn honour(subject: &[u8; 32], badges: u32) -> Vec<u8> {
    let mut b = b"veasna-honour-v1".to_vec();
    b.extend_from_slice(subject);
    b.extend_from_slice(&badges.to_be_bytes());
    b.extend_from_slice(&7u64.to_be_bytes());
    b.extend_from_slice(&(T0 as u64).to_be_bytes());
    b.extend_from_slice(&pk(&OWNER));
    sign(&OWNER, b)
}

fn points(subject: &[u8; 32], n: u32, serial: u64) -> Vec<u8> {
    let mut b = b"veasna-points-v1".to_vec();
    b.extend_from_slice(subject);
    b.extend_from_slice(&n.to_be_bytes());
    b.extend_from_slice(&serial.to_be_bytes());
    b.extend_from_slice(&(T0 as u64).to_be_bytes());
    b.extend_from_slice(&pk(&OWNER));
    sign(&OWNER, b)
}

fn owner_rec(magic: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut b = magic.to_vec();
    for p in parts {
        b.extend_from_slice(p);
    }
    b.extend_from_slice(&pk(&OWNER));
    sign(&OWNER, b)
}

fn text(s: &str) -> Vec<u8> {
    let mut v = vec![s.len() as u8];
    v.extend_from_slice(s.as_bytes());
    v
}

fn person(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Gives `who` an owner grant of `n` points.
fn lift(l: &mut Ledger, who: &[u8; 32], n: u32, serial: u64) {
    l.touch(&pk(who), T0);
    l.submit(&points(&pk(who), n, serial), None, Source::Member, T0, None)
        .unwrap();
}

/// A normal user lifted to 100 by an owner grant, so they can endorse.
fn normal_endorser(l: &mut Ledger, n: u8) -> [u8; 32] {
    let s = person(n);
    lift(l, &s, 100, 1000 + n as u64);
    s
}

fn ask_name(l: &mut Ledger, holder: &[u8; 32], name: &str, kind: u8, now: i64) -> Result<Vec<u8>, Reject> {
    let h = pk(holder);
    let seq = l.picks.get(&hx(&h)).map(|p| p.seq).unwrap_or(0) + 1;
    let k = if kind == 3 {
        NameKind::Repick
    } else {
        NameKind::Chosen
    };
    let sig = crate::ed::sign(holder, &rep::name_request_msg(&h, name, seq, k));
    l.issue_name(&R1, &h, name, seq, kind, &sig, now)
}

#[test]
fn endorsements_follow_the_locked_rules() {
    let mut l = ledger();
    let alice = person(1);
    let a = pk(&alice);
    l.touch(&a, T0);
    let t = T0 + 8 * DAY_MS;

    // A normal user below 100 can't endorse.
    let low = person(40);
    l.touch(&pk(&low), T0);
    let e = make_endorsement(&low, &a, t, "");
    assert_eq!(
        l.endorse(&e, None, &[], Source::Member, None, t),
        Err(Reject::EndorserScore)
    );

    // Too new: Bob joined today.
    let bob = person(2);
    l.touch(&pk(&bob), t);
    let n1 = normal_endorser(&mut l, 50);
    let e = make_endorsement(&n1, &pk(&bob), t, "");
    assert_eq!(
        l.endorse(&e, None, &[], Source::Member, None, t),
        Err(Reject::TooNew)
    );

    // Normal endorsements alone stop at 80.
    for i in 0..9u8 {
        let n = normal_endorser(&mut l, 60 + i);
        let e = make_endorsement(&n, &a, t, "neighbour");
        assert_eq!(
            l.endorse(&e, None, &[], Source::Member, None, t),
            Ok(Applied::New)
        );
        assert_eq!(
            l.endorse(&e, None, &[], Source::Member, None, t),
            Ok(Applied::Duplicate)
        );
    }
    assert_eq!(l.score_of(&hx(&a)).0, 80);
    assert_eq!(l.level_of(&hx(&a)), Level::New);

    // A Tester (with the badge as evidence) lifts her past 100; normals count again.
    let tester = person(3);
    let te = make_endorsement(&tester, &a, t, "tested with me");
    assert_eq!(
        l.endorse(
            &te,
            None,
            &[honour(&pk(&tester), rep::BADGE_TESTER)],
            Source::Member,
            None,
            t
        ),
        Ok(Applied::New)
    );
    assert_eq!(l.score_of(&hx(&a)).0, 25 + 90);
    assert_eq!(l.level_of(&hx(&a)), Level::Trusted);
    assert!(l.pending_auto.contains_key(&hx(&a)));

    // Quota: a normal user gives 5 in 30 days.
    let q = normal_endorser(&mut l, 80);
    for i in 0..6u8 {
        let s = person(100 + i);
        l.touch(&pk(&s), T0);
        let e = make_endorsement(&q, &pk(&s), t, "");
        let r = l.endorse(&e, None, &[], Source::Member, None, t);
        if i < 5 {
            assert_eq!(r, Ok(Applied::New), "endorsement {i}");
        } else {
            assert_eq!(r, Err(Reject::Quota));
        }
    }

    // A normal endorser not known here proves 100 with their own stamp.
    let far = person(90);
    let mut other = ledger();
    lift(&mut other, &far, 120, 9);
    let stamp = other.stamp(&R2, &pk(&far), t);
    let e = make_endorsement(&far, &a, t, "");
    assert_eq!(
        l.endorse(&e, None, &[], Source::Member, None, t),
        Err(Reject::EndorserScore)
    );
    assert_eq!(
        l.endorse(&e, Some(&stamp), &[], Source::Member, None, t),
        Ok(Applied::New)
    );

    // Dated three days back is too old for a new submission, fine on a recalc.
    let late_from = normal_endorser(&mut l, 81);
    let late = make_endorsement(&late_from, &a, T0 + 7 * DAY_MS, "");
    let t2 = t + 2 * DAY_MS;
    assert_eq!(
        l.endorse(&late, None, &[], Source::Member, None, t2),
        Err(Reject::Clock)
    );
    assert_eq!(l.submit(&late, None, Source::Recalc, t2, None), Ok(Applied::New));

    // A flag zeroes her earned points and pauses her endorsers for 30 days.
    let flag = owner_rec(
        rep::MAGIC_FLAG,
        &[&a, &[1], &1u64.to_be_bytes(), &((t + 1) as u64).to_be_bytes()],
    );
    assert_eq!(
        l.submit(&flag, None, Source::Member, t + 1, None),
        Ok(Applied::New)
    );
    assert_eq!(l.score_of(&hx(&a)).0, 0);
    let s = person(110);
    l.touch(&pk(&s), T0);
    let e = make_endorsement(&tester, &pk(&s), t + 2, "");
    assert_eq!(
        l.endorse(&e, None, &[], Source::Member, None, t + 2),
        Err(Reject::Paused)
    );
    let clear = owner_rec(
        rep::MAGIC_FLAG,
        &[&a, &[0], &2u64.to_be_bytes(), &((t + 3) as u64).to_be_bytes()],
    );
    l.submit(&clear, None, Source::Member, t + 3, None).unwrap();
    assert!(l.score_of(&hx(&a)).0 >= 100);

    // A grant not signed by an issuer is refused.
    let mut forged = b"veasna-points-v1".to_vec();
    forged.extend_from_slice(&a);
    forged.extend_from_slice(&500u32.to_be_bytes());
    forged.extend_from_slice(&1u64.to_be_bytes());
    forged.extend_from_slice(&(T0 as u64).to_be_bytes());
    forged.extend_from_slice(&pk(&alice));
    let forged = sign(&alice, forged);
    assert_eq!(
        l.submit(&forged, None, Source::Member, t, None),
        Err(Reject::NotAllowed)
    );
}

#[test]
fn names_witnesses_and_the_directory() {
    let mut r1 = ledger();
    let mut r2 = ledger();
    let now = T0 + 10 * DAY_MS;
    let alice = person(1);
    let a = pk(&alice);
    lift(&mut r1, &alice, 150, 1);

    // Trusted: 5+ characters with a digit; one free pick.
    assert_eq!(ask_name(&mut r1, &alice, "sokha", 1, now), Err(Reject::NameRules));
    let cert = ask_name(&mut r1, &alice, "sok77", 1, now).unwrap();
    assert_eq!(ask_name(&mut r1, &alice, "sok78", 1, now), Err(Reject::NoChange));
    // Only the registrars issue names.
    let sig = crate::ed::sign(&alice, &rep::name_request_msg(&a, "sok79", 2, NameKind::Chosen));
    assert_eq!(
        r1.issue_name(&R3, &a, "sok79", 2, 1, &sig, now),
        Err(Reject::NotRegistrar)
    );
    // Not shown until a second witness signs.
    assert!(r1.lookup("sok77").is_none());
    assert_eq!(rep::parse_stamp(&r1.stamp(&R1, &a, now)).unwrap().name, "");

    // Sync to relay 2, which witnesses it; sync back.
    let (items, next) = r1.since(0, 500);
    assert!(next > 0);
    for i in &items {
        r2.apply_peer(i, now, Some(&R2)).unwrap();
    }
    assert_eq!(r2.score_of(&hx(&a)).0, 150, "grants sync");
    let (back, _) = r2.since(0, 500);
    for i in &back {
        let _ = r1.apply_peer(i, now, Some(&R1));
    }
    let e = r1.lookup("@@sok77").unwrap();
    assert_eq!((e.name.as_str(), e.level), ("sok77", 1));
    let st = rep::parse_stamp(&r1.stamp(&R1, &a, now)).unwrap();
    assert_eq!((st.name.as_str(), st.witnesses, st.level), ("sok77", 1, 1));
    let (c, w) = r1.certificate(&hx(&a)).unwrap();
    assert_eq!((c, w.len()), (hx(&cert), 1));

    // Look-alikes are taken.
    let bob = person(2);
    lift(&mut r1, &bob, 150, 2);
    assert_eq!(ask_name(&mut r1, &bob, "s0k77", 1, now), Err(Reject::NameTaken));
    assert_eq!(ask_name(&mut r1, &bob, "s0k_77", 1, now), Err(Reject::NameTaken));

    // A Verified member's witness (collected peer-to-peer, handed in by anyone) counts; a normal
    // user's doesn't. The relay queue is retired: always empty.
    let v = person(9);
    r1.submit(
        &honour(&pk(&v), rep::BADGE_VERIFIED),
        None,
        Source::Member,
        now,
        None,
    )
    .unwrap();
    assert!(r1.witness_queue(&pk(&v), now).unwrap().is_empty());
    assert_eq!(r1.witness_queue(&pk(&bob), now), Err(Reject::NotAllowed));
    let h = rep::sha256(&cert);
    let mw = rep::make_witness(&v, &h, now);
    assert_eq!(r1.submit(&mw, None, Source::Member, now, None), Ok(Applied::New));
    assert!(r1.witness_queue(&pk(&v), now).unwrap().is_empty());
    let nw = rep::make_witness(&bob, &h, now);
    assert_eq!(
        r1.submit(&nw, None, Source::Member, now, None),
        Err(Reject::NotAllowed)
    );
    assert_eq!(r1.certificate(&hx(&a)).unwrap().1.len(), 2);

    // Directory: prefix, display name (only when allowed), 3 characters.
    let p = make_profile(&alice, true, "Sokha Chan", None, now);
    assert_eq!(r1.submit(&p, None, Source::Member, now, None), Ok(Applied::New));
    assert_eq!(r1.search("sok").len(), 1);
    assert_eq!(r1.search("chan")[0].display, "Sokha Chan");
    assert!(r1.search("@@chan").is_empty(), "@@ searches names only");
    assert!(r1.search("so").is_empty());
    let hidden = make_profile(&alice, false, "Sokha Chan", None, now + 1);
    r1.submit(&hidden, None, Source::Member, now + 1, None).unwrap();
    assert!(r1.search("chan").is_empty());
    assert_eq!(r1.search("sok7").len(), 1);

    // Thumbnail: a 128×128 WebP that matches the hash.
    let mut webp = b"RIFF\0\0\0\0WEBPVP8X\x0a\0\0\0\0\0\0\0".to_vec();
    webp.extend_from_slice(&[127, 0, 0, 127, 0, 0]);
    let th = rep::sha256(&webp);
    let p = make_profile(&alice, true, "Sokha", Some(&th), now + 2);
    assert_eq!(
        r1.submit(&p, None, Source::Member, now + 2, None),
        Err(Reject::Thumbnail)
    );
    assert_eq!(
        r1.submit(&p, Some(&webp), Source::Member, now + 2, None),
        Ok(Applied::New)
    );
    assert_eq!(r1.thumbnail(&hx(&th)), Some(webp.clone()));
    assert_eq!(r1.search("sok")[0].thumb, hx(&th));

    // Established: one change at that level, 4 characters.
    r1.submit(&points(&a, 200, 3), None, Source::Member, now, None)
        .unwrap();
    assert_eq!(r1.level_of(&hx(&a)), Level::Established);
    assert_eq!(r1.standing(&a, now).may_pick, "change");
    ask_name(&mut r1, &alice, "sokh", 1, now + 3).unwrap();
    assert_eq!(r1.standing(&a, now).may_pick, "");
    // The old name is locked 90 days.
    assert_eq!(
        ask_name(&mut r1, &bob, "sok77", 1, now + 4),
        Err(Reject::NameTaken)
    );
    let later = now + 91 * DAY_MS;
    r1.prune(later);
    assert!(r1.names.contains_key(&hx(&a)), "active this year");
    assert!(ask_name(&mut r1, &bob, "sok77", 1, later).is_ok());

    // The owner revokes: a free re-pick.
    let rv = owner_rec(
        rep::MAGIC_REVOKE,
        &[&a, &text("sokh"), &((later + 5) as u64).to_be_bytes()],
    );
    assert_eq!(
        r1.submit(&rv, None, Source::Member, later + 5, None),
        Ok(Applied::New)
    );
    assert!(r1.lookup("sokh").is_none());
    assert_eq!(r1.standing(&a, later + 5).may_pick, "repick");
    assert!(ask_name(&mut r1, &alice, "chan88", 3, later + 6).is_ok());

    // Names inactive 12 months are freed (no badge).
    r1.prune(later + 400 * DAY_MS);
    assert!(!r1.names.contains_key(&hx(&a)));
}

#[test]
fn automatic_names_and_registrar_failover() {
    let mut r1 = ledger();
    let mut r2 = ledger();
    let alice = person(1);
    let a = pk(&alice);
    let t = T0 + 8 * DAY_MS;
    let tester = person(3);
    let e = make_endorsement(&tester, &a, t, "");
    let badge = honour(&pk(&tester), rep::BADGE_TESTER);
    for l in [&mut r1, &mut r2] {
        l.touch(&a, T0);
        l.endorse(&e, None, std::slice::from_ref(&badge), Source::Member, None, t)
            .unwrap();
    }
    // The backup waits 60 s for the primary.
    assert_eq!(r2.issue_auto_names(&R2, t + 1_000), 0);
    assert_eq!(r1.issue_auto_names(&R1, t), 1);
    let name = r1.standing(&a, t).name.unwrap();
    assert_eq!(name.len(), 10);
    assert!(rep::check_syntax(&name));
    // Synced before the backup's turn: the backup issues nothing.
    for i in r1.since(0, 500).0 {
        let _ = r2.apply_peer(&i, t + 2_000, Some(&R2));
    }
    assert_eq!(r2.issue_auto_names(&R2, t + 61_000), 0);
    assert_eq!(r2.standing(&a, t).name, Some(name));

    // Without the primary the backup issues after 60 s; a relay outside the registrars never.
    let mut r3 = ledger();
    let mut r4 = ledger();
    for l in [&mut r3, &mut r4] {
        l.touch(&a, T0);
        l.endorse(&e, None, std::slice::from_ref(&badge), Source::Member, None, t)
            .unwrap();
    }
    assert_eq!(r3.issue_auto_names(&R3, t + 120_000), 0);
    assert_eq!(r4.issue_auto_names(&R2, t + 61_000), 1);
}

#[test]
fn moves_reports_leases_and_snapshots() {
    let mut l = ledger();
    let now = T0 + 10 * DAY_MS;
    let alice = person(1);
    let a = pk(&alice);
    let a2 = pk(&person(11));
    lift(&mut l, &alice, 150, 1);
    ask_name(&mut l, &alice, "sok77", 1, now).unwrap();
    l.submit(&honour(&a, rep::BADGE_TESTER), None, Source::Member, now, None)
        .unwrap();

    // Identity move: badges, grants and score follow; the name waits for the new key.
    let mv = owner_rec(rep::MAGIC_MOVE, &[&a, &a2, &(now as u64).to_be_bytes()]);
    assert_eq!(l.submit(&mv, None, Source::Member, now, None), Ok(Applied::New));
    assert_eq!(l.score_of(&hx(&a2)).0, 500 + 150);
    assert_eq!(l.standing(&a2, now).may_pick, "repick");
    let bob = person(2);
    lift(&mut l, &bob, 150, 2);
    assert_eq!(ask_name(&mut l, &bob, "sok77", 1, now), Err(Reject::NameTaken));
    assert!(ask_name(&mut l, &person(11), "sok77", 3, now).is_ok());

    // Reports go to the owner's queue only, 10 a day, and change nothing.
    for i in 0..10 {
        l.report(&pk(&bob), &a2, &format!("spam {i}"), now).unwrap();
    }
    assert_eq!(l.report(&pk(&bob), &a2, "more", now), Err(Reject::Limit));
    assert_eq!(l.reports(&pk(&bob)), Err(Reject::NotAllowed));
    assert_eq!(l.reports(&pk(&OWNER)).unwrap().len(), 10);
    assert_eq!(l.score_of(&hx(&a2)).0, 650);

    // One device holds the task lease for an hour.
    let (d1, d2) = ([1u8; 32], [2u8; 32]);
    assert_eq!(l.lease(&a, &d1, now).device, hx(&d1));
    assert_eq!(l.lease(&a, &d2, now + 1).device, hx(&d1));
    assert_eq!(l.lease(&a, &d2, now + rep::TASK_LEASE_MS + 1).device, hx(&d2));

    // Snapshot and restore keep everything.
    let snap = l.snapshot();
    let mut back = Ledger::restore(&snap).unwrap();
    back.issuers = l.issuers.clone();
    back.relays = l.relays.clone();
    assert_eq!(back.score_of(&hx(&a2)), l.score_of(&hx(&a2)));
    assert_eq!(back.standing(&a2, now), l.standing(&a2, now));
    assert_eq!(back.last_seq(), l.last_seq());
}

fn honour_at(issuer: &[u8; 32], subject: &[u8; 32], badges: u32, serial: u64, at: i64) -> Vec<u8> {
    let mut b = b"veasna-honour-v1".to_vec();
    b.extend_from_slice(subject);
    b.extend_from_slice(&badges.to_be_bytes());
    b.extend_from_slice(&serial.to_be_bytes());
    b.extend_from_slice(&(at as u64).to_be_bytes());
    b.extend_from_slice(&pk(issuer));
    sign(issuer, b)
}

/// The newest certificate from either issuer key decides; a no-badge one takes them all back;
/// every certificate is kept, syncs to other relays, and an older one arriving late changes nothing.
#[test]
fn newest_badge_certificate_decides() {
    const BACKUP: [u8; 32] = [0x56; 32];
    let mut l = ledger();
    l.issuers.insert(pk(&BACKUP));
    let p = pk(&[0x70; 32]);
    let ph = hx(&p);
    let give = honour_at(&OWNER, &p, rep::BADGE_TESTER | rep::BADGE_VERIFIED, 1, T0);
    let take = honour_at(&BACKUP, &p, rep::BADGE_TESTER, 2, T0 + 1000);
    let none = honour_at(&OWNER, &p, 0, 3, T0 + 2000);
    assert_eq!(l.submit(&give, None, Source::Member, T0, None), Ok(Applied::New));
    assert_eq!(l.badges_of(&ph), rep::BADGE_TESTER | rep::BADGE_VERIFIED);
    assert_eq!(l.submit(&take, None, Source::Member, T0, None), Ok(Applied::New));
    assert_eq!(l.badges_of(&ph), rep::BADGE_TESTER);
    assert_eq!(l.submit(&none, None, Source::Member, T0, None), Ok(Applied::New));
    assert_eq!(l.badges_of(&ph), 0);
    assert_eq!(l.honours_of(&ph), vec![hx(&give), hx(&take), hx(&none)]);

    // Another relay gets them in another order and agrees.
    let mut l2 = ledger();
    l2.issuers.insert(pk(&BACKUP));
    for r in [&none, &give, &take] {
        l2.submit(r, None, Source::Member, T0, None).unwrap();
    }
    assert_eq!(l2.badges_of(&ph), 0);
    assert_eq!(l2.honours_of(&ph), l.honours_of(&ph));

    // Early Bird alone: the badge mailbox limits, but no reputation base.
    let early = honour_at(&OWNER, &p, rep::BADGE_EARLY_BIRD, 4, T0 + 3000);
    assert_eq!(l.submit(&early, None, Source::Member, T0, None), Ok(Applied::New));
    assert_eq!(l.badges_of(&ph), rep::BADGE_EARLY_BIRD);
    assert!(l.has_badge(&ph));
    assert_eq!(rep::badge_base(l.badges_of(&ph)), rep::badge_base(0));
    assert_eq!(rep::badge_weight(l.badges_of(&ph), false), None);
    let none2 = honour_at(&OWNER, &p, 0, 5, T0 + 4000);
    l.submit(&none2, None, Source::Member, T0, None).unwrap();
    assert!(!l.has_badge(&ph));

    // An untrusted key can't give or take.
    let fake = honour_at(&[0x57; 32], &p, rep::BADGE_OFFICIAL, 9, T0 + 9000);
    assert!(l.submit(&fake, None, Source::Member, T0, None).is_err());
    assert_eq!(l.badges_of(&ph), 0);
}

#[test]
fn device_vote_better_rank_takes_the_lease() {
    let mut l = Ledger::default();
    let a = [1u8; 32];
    let (phone, desk, pin) = ([2u8; 32], [3u8; 32], [4u8; 32]);
    let now = 1_765_000_000_000;
    // A phone takes the free lease; an unranked (older) app never takes it over.
    assert_eq!(l.lease_ranked(&a, &phone, 4, now).device, hx(&phone));
    assert_eq!(l.lease(&a, &desk, now + 1).device, hx(&phone));
    // A desktop ranks better and takes over; the phone can't take it back.
    assert_eq!(l.lease_ranked(&a, &desk, 2, now + 2).device, hx(&desk));
    assert_eq!(l.lease_ranked(&a, &phone, 4, now + 3).device, hx(&desk));
    // A pinned device wins; the holder renewing keeps its new rank.
    let p = l.lease_ranked(&a, &pin, 0, now + 4);
    assert_eq!((p.device.as_str(), p.rank), (hx(&pin).as_str(), 0));
    assert_eq!(l.lease_ranked(&a, &desk, 1, now + 5).device, hx(&pin));
    // Unpinned, it renews at its real rank, and a better device takes over.
    assert_eq!(l.lease_ranked(&a, &pin, 4, now + 6).rank, 4);
    assert_eq!(l.lease_ranked(&a, &desk, 2, now + 7).device, hx(&desk));
}
