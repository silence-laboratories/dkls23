// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! Protocol for refreshing existing keyshares without changing the corresponding public key

use std::fmt;

use k256::{
    elliptic_curve::{group::GroupEncoding, PrimeField},
    NonZeroScalar, ProjectivePoint, Scalar,
};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use sl_mpc_mate::coord::*;

use crate::keygen::utils::{get_birkhoff_coefficients, get_lagrange_coeff};

use crate::{
    keygen::{run_inner, KeyRefreshData, KeygenError, Keyshare},
    proto::{tags::*, *},
    setup::KeygenSetupMessage,
    Seed,
};

/// Cursor over an input buffer; every read is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn array32(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
}

/// Keyshare for refresh of a party.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyshareForRefresh {
    /// Rank of each party
    pub rank_list: Vec<u8>,

    /// Threshold value
    pub threshold: u8,

    /// Public key of the generated key.
    pub public_key: ProjectivePoint,

    // Root chain code (used to derive child public keys)
    pub(crate) root_chain_code: [u8; 32],

    /// set s_i to None if party_i lost their key_share
    pub s_i: Option<Scalar>,

    /// set s_i to None if party_i lost their key_share
    pub x_i_list: Option<Vec<NonZeroScalar>>,

    /// list of participants ids who lost their key_shares,
    /// should be in range [0, n-1]
    pub lost_keyshare_party_ids: Vec<u8>,

    /// Part ID from key share
    pub party_id: u8,
}

impl fmt::Debug for KeyshareForRefresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyshareForRefresh")
            .field("rank_list", &self.rank_list)
            .field("threshold", &self.threshold)
            .field("public_key", &self.public_key)
            .field("lost_keyshare_party_ids", &self.lost_keyshare_party_ids)
            .finish()
    }
}

impl KeyshareForRefresh {
    #[allow(clippy::too_many_arguments)]
    /// Create new KeyshareForRefresh object.
    /// # Warning
    /// It is recommended to use `KeyshareForRefresh::from_keyshare()` and `KeyshareForRefresh::from_lost_keyshare()` instead.
    /// This is for advanced usecases only.
    pub fn new(
        rank_list: Vec<u8>,
        threshold: u8,
        public_key: ProjectivePoint,
        root_chain_code: [u8; 32],
        s_i: Option<Scalar>,
        x_i_list: Option<Vec<NonZeroScalar>>,
        lost_keyshare_party_ids: Vec<u8>,
        party_id: u8,
    ) -> Self {
        Self {
            rank_list,
            threshold,
            public_key,
            root_chain_code,
            s_i,
            x_i_list,
            lost_keyshare_party_ids,
            party_id,
        }
    }
    /// Create KeyshareForRefresh struct from Keyshare
    pub fn from_keyshare(
        keyshare: &Keyshare,
        lost_keyshare_party_ids: Option<Vec<u8>>,
    ) -> Self {
        let lost_keyshare_party_ids =
            lost_keyshare_party_ids.unwrap_or_default();
        Self {
            rank_list: keyshare.rank_list(),
            threshold: keyshare.threshold,
            public_key: keyshare.public_key(),
            root_chain_code: keyshare.root_chain_code,
            s_i: Some(keyshare.s_i()),
            x_i_list: Some(keyshare.x_i_list()),
            lost_keyshare_party_ids,
            party_id: keyshare.party_id,
        }
    }

    /// Create KeyshareForRefresh struct for the participant who lost their keyshare
    pub fn from_lost_keyshare(
        rank_list: Vec<u8>,
        threshold: u8,
        public_key: ProjectivePoint,
        lost_keyshare_party_ids: Vec<u8>,
        party_id: u8,
    ) -> Self {
        Self {
            rank_list,
            threshold,
            public_key,
            root_chain_code: [0u8; 32],
            s_i: None,
            x_i_list: None,
            lost_keyshare_party_ids,
            party_id,
        }
    }

    /// Checks that the fields are consistent with each other.
    ///
    /// Called by [`from_bytes`](Self::from_bytes) and [`run`]. Use it to
    /// check a value built with [`new`](Self::new).
    pub fn validate(&self) -> Result<(), KeygenError> {
        let invalid = Err(KeygenError::InvalidKeyRefresh);
        let n = self.rank_list.len();

        if !(2..=u8::MAX as usize).contains(&n) {
            return invalid;
        }
        if self.threshold < 2 || self.threshold as usize > n {
            return invalid;
        }
        if self.party_id as usize >= n {
            return invalid;
        }
        if self.public_key == ProjectivePoint::IDENTITY {
            return invalid;
        }

        // lost ids: in range and unique
        let mut seen = [false; 256];
        for &id in &self.lost_keyshare_party_ids {
            if id as usize >= n
                || core::mem::replace(&mut seen[id as usize], true)
            {
                return invalid;
            }
        }
        // enough remaining shares to recover the key (same rule as DKG)
        if self.lost_keyshare_party_ids.len() > n - self.threshold as usize {
            return invalid;
        }

        // A party either holds its share (s_i and x_i_list) or is listed
        // as lost (neither). Anything else is ambiguous.
        let is_lost = seen[self.party_id as usize];
        match (&self.s_i, &self.x_i_list) {
            (Some(_), Some(x_i_list)) if !is_lost => {
                if x_i_list.len() != n {
                    return invalid;
                }
                let mut reprs: Vec<_> =
                    x_i_list.iter().map(|x| x.to_repr()).collect();
                reprs.sort_unstable();
                if reprs.windows(2).any(|w| w[0] == w[1]) {
                    return invalid;
                }
            }
            (None, None) if is_lost => {}
            _ => return invalid,
        }

        Ok(())
    }

    /// Serializes the key share for refresh.
    ///
    /// # Security
    ///
    /// The encoding contains the secret share `s_i` in clear. Store it
    /// only encrypted, wipe the returned buffer after use, and never send
    /// it to other parties.
    ///
    /// # Panics
    ///
    /// Panics if a list has more than 255 entries. Values produced by
    /// `from_keyshare` and `from_bytes` never do; check
    /// [`validate`](Self::validate) for values built with `new`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let len_u8 =
            |len: usize| u8::try_from(len).expect("at most 255 entries");

        let mut bytes = Vec::with_capacity(self.size());

        bytes.push(self.party_id);

        bytes.push(len_u8(self.rank_list.len()));
        bytes.extend_from_slice(&self.rank_list);

        bytes.push(self.threshold);

        bytes.extend_from_slice(&self.public_key.to_affine().to_bytes());

        bytes.extend_from_slice(&self.root_chain_code);

        if let Some(s_i) = self.s_i {
            bytes.push(1);
            bytes.extend_from_slice(&s_i.to_bytes());
        } else {
            bytes.push(0);
        }

        if let Some(x_i_list) = &self.x_i_list {
            bytes.push(len_u8(x_i_list.len()));
            for x_i in x_i_list {
                bytes.extend_from_slice(&x_i.to_bytes());
            }
        } else {
            bytes.push(0);
        }

        bytes.push(len_u8(self.lost_keyshare_party_ids.len()));
        bytes.extend_from_slice(&self.lost_keyshare_party_ids);

        bytes
    }

    /// Deserializes and validates a key share for refresh.
    ///
    /// Returns `None` if the encoding is malformed, has trailing bytes,
    /// contains a non-canonical scalar or point, or fails
    /// [`validate`](Self::validate).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);

        let party_id = r.byte()?;

        let rank_list_len = r.byte()? as usize;
        let rank_list = r.take(rank_list_len)?.to_vec();

        let threshold = r.byte()?;

        let public_key = r.take(33).and_then(|b| {
            ProjectivePoint::from_bytes(b.into()).into_option()
        })?;

        let root_chain_code = r.array32()?;

        let s_i = match r.byte()? {
            0 => None,
            1 => {
                let s_i_bytes = Zeroizing::new(r.array32()?);
                // a non-canonical scalar is an error, not a lost share
                Some(Option::<Scalar>::from(Scalar::from_repr(
                    (*s_i_bytes).into(),
                ))?)
            }
            _ => return None,
        };

        let x_i_list_len = r.byte()? as usize;
        let x_i_list = if x_i_list_len == 0 {
            None
        } else {
            let mut x_i_list = Vec::with_capacity(x_i_list_len);
            for _ in 0..x_i_list_len {
                let x_i: NonZeroScalar = Option::from(
                    NonZeroScalar::from_repr(r.array32()?.into()),
                )?;
                x_i_list.push(x_i);
            }
            Some(x_i_list)
        };

        let lost_len = r.byte()? as usize;
        let lost_keyshare_party_ids = r.take(lost_len)?.to_vec();

        // no trailing bytes
        if !r.0.is_empty() {
            return None;
        }

        let share = Self {
            rank_list,
            threshold,
            public_key,
            root_chain_code,
            s_i,
            x_i_list,
            lost_keyshare_party_ids,
            party_id,
        };

        share.validate().is_ok().then_some(share)
    }

    fn size(&self) -> usize {
        let mut size = 1 + self.rank_list.len();
        size += 1; // party_id
        size += 1;
        size += 33;
        size += 32;
        size += 1;
        if self.s_i.is_some() {
            size += 32;
        }
        if let Some(x_i_list) = &self.x_i_list {
            size += 1;
            size += x_i_list.len() * 32;
        } else {
            size += 1;
        }
        size += 1 + self.lost_keyshare_party_ids.len();
        size
    }
}

/// Execute Key Refresh protocol.
///
/// # Security
///
/// A fresh, cryptographically secure random `seed` MUST be generated
/// independently by each party for every protocol execution.
///
/// The seed MUST remain secret and MUST NOT be reused, even if
/// a previous execution failed or was aborted.
///
/// Reusing a seed may compromise the security of the protocol.
pub async fn run<R, S>(
    setup: S,
    seed: Seed,
    relay: R,
    old_keyshare: KeyshareForRefresh,
) -> Result<Keyshare, KeygenError>
where
    S: KeygenSetupMessage,
    R: Relay,
{
    let abort_msg = create_abort_message(&setup);
    let mut relay = FilteredMsgRelay::new(relay);

    // Reject inconsistent input before any computation. Peers are told
    // to abort instead of waiting for a timeout.
    let checked = old_keyshare.validate().and_then(|()| {
        if old_keyshare.rank_list.len() == setup.total_participants() {
            Ok(())
        } else {
            Err(KeygenError::InvalidKeyRefresh)
        }
    });
    if let Err(err) = checked {
        let _ = relay.send(abort_msg).await;
        let _ = relay.close().await;
        return Err(err);
    }

    let my_party_id = old_keyshare.party_id;
    let n = setup.total_participants();

    let mut s_i_0 = Zeroizing::new(Scalar::ZERO);
    if let (Some(s_i), Some(x_i_list)) =
        (&old_keyshare.s_i, &old_keyshare.x_i_list)
    {
        // calculate additive share s_i_0 of participant_i,
        // \sum_{i=0}^{n-1} s_i_0 = private_key
        let rank_list = &old_keyshare.rank_list;
        // in range: party_id < n == x_i_list.len(), checked above
        let x_i = &x_i_list[my_party_id as usize];

        let party_ids_with_keyshares = (0..n as u8)
            .filter(|p| {
                !old_keyshare.lost_keyshare_party_ids.contains(&{ *p })
            })
            .collect::<Vec<_>>();

        let all_ranks_zero = rank_list.iter().all(|r| r == &0u8);

        let lambda = if all_ranks_zero {
            get_lagrange_coeff(x_i, x_i_list, &party_ids_with_keyshares)
        } else {
            get_birkhoff_coefficients(
                rank_list,
                x_i_list,
                &party_ids_with_keyshares,
            )
            .get(&(my_party_id as usize))
            .cloned()
            .unwrap_or(Scalar::ZERO)
        };

        *s_i_0 = lambda * s_i;
    }

    let key_refresh_data = KeyRefreshData {
        s_i_0: *s_i_0,
        lost_keyshare_party_ids: old_keyshare.lost_keyshare_party_ids.clone(),
        expected_public_key: old_keyshare.public_key,
        root_chain_code: old_keyshare.root_chain_code,
    };

    let result: Result<Keyshare, KeygenError> =
        run_inner(setup, seed, &mut relay, Some(&key_refresh_data)).await;

    let new_keyshare = match result {
        Ok(eph_keyshare) => eph_keyshare,

        Err(KeygenError::AbortProtocol(p)) => {
            return Err(KeygenError::AbortProtocol(p))
        }

        Err(KeygenError::SendMessage) => {
            return Err(KeygenError::SendMessage)
        }

        Err(err_message) => {
            #[cfg(feature = "tracing")]
            tracing::debug!("sending abort message");

            // ignore error of sending abort message
            let _ = relay.send(abort_msg).await;

            return Err(err_message);
        }
    };

    let _ = relay.close().await;

    Ok(new_keyshare)
}

/// Generate ValidatedSetup and seed for Key refresh
#[cfg(any(test, feature = "test-support"))]
pub fn setup_key_refresh(
    t: u8,
    n: u8,
    n_i_list: Option<&[u8]>,
    key_shares_for_refresh: Vec<KeyshareForRefresh>,
) -> Vec<(
    crate::setup::keygen::SetupMessage,
    [u8; 32],
    KeyshareForRefresh,
)> {
    super::utils::setup_keygen(None, t, n, n_i_list)
        .into_iter()
        .zip(key_shares_for_refresh)
        .map(|((setup, seed), share)| (setup, seed, share))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use k256::elliptic_curve::group::GroupEncoding;

    use super::*;

    use tokio::task::JoinSet;

    use crate::keygen::utils::gen_keyshares;

    use crate::sign::{run as run_dsg, setup_dsg};

    // (flavor = "multi_thread")
    #[tokio::test(flavor = "multi_thread")]
    async fn r1() {
        let mut old_shares = gen_keyshares(2, 3, Some(&[0, 0, 0])).await;

        old_shares.swap(0, 2);

        let coord = SimpleMessageRelay::new();

        let mut parties = JoinSet::new();

        let key_shares_for_refresh = old_shares
            .iter()
            .map(|share| KeyshareForRefresh::from_keyshare(share, None))
            .collect();

        for (setup, seed, share) in
            setup_key_refresh(2, 3, Some(&[0, 1, 1]), key_shares_for_refresh)
        {
            parties.spawn(run(setup, seed, coord.connect(), share));
        }

        let mut new_shares = vec![];
        while let Some(fini) = parties.join_next().await {
            let fini = fini.unwrap();

            if let Err(ref err) = fini {
                println!("error {}", err);
            }

            assert!(fini.is_ok());

            let new_share = fini.unwrap();
            let pk = hex::encode(new_share.public_key().to_bytes());

            new_shares.push(Arc::new(new_share));

            println!("PK {}", pk);
        }

        // sign with new key_shares
        let coord = SimpleMessageRelay::new();

        new_shares.sort_by_key(|share| share.party_id);
        let subset = &new_shares[0..2_usize];

        let mut parties: JoinSet<Result<_, _>> = JoinSet::new();
        for (setup, seed) in setup_dsg(None, subset, "m") {
            parties.spawn(run_dsg(setup, seed, coord.connect()));
        }

        while let Some(fini) = parties.join_next().await {
            let fini = fini.unwrap();

            if let Err(ref err) = fini {
                println!("error {err:?}");
            }
            let _fini = fini.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recover_lost_share() {
        let coord = SimpleMessageRelay::new();
        let mut parties = JoinSet::new();

        let t = 2;
        let n = 4;
        let rank_list = [0, 0, 0, 0];
        let old_keyshares = gen_keyshares(t, n, Some(&rank_list)).await;
        let public_key = old_keyshares[0].public_key();

        // party_0 and party_1 key_shares was lost
        let lost_keyshare_party_ids = vec![0, 1];
        let rank_list = vec![0u8, 0u8, 0u8, 0u8];
        let mut key_shares_for_refresh = Vec::with_capacity(n as usize);
        key_shares_for_refresh.push(KeyshareForRefresh::from_lost_keyshare(
            rank_list.clone(),
            t,
            public_key,
            lost_keyshare_party_ids.clone(),
            0,
        ));
        key_shares_for_refresh.push(KeyshareForRefresh::from_lost_keyshare(
            rank_list,
            t,
            public_key,
            lost_keyshare_party_ids,
            1,
        ));
        key_shares_for_refresh.push(KeyshareForRefresh::from_keyshare(
            &old_keyshares[2],
            Some(vec![0, 1]),
        ));
        key_shares_for_refresh.push(KeyshareForRefresh::from_keyshare(
            &old_keyshares[3],
            Some(vec![0, 1]),
        ));

        // recover lost key_share
        for (setup, seed, share) in setup_key_refresh(
            t,
            n,
            Some(&[0, 0, 0, 0]),
            key_shares_for_refresh,
        ) {
            parties.spawn(run(setup, seed, coord.connect(), share));
        }

        let mut new_shares = vec![];
        while let Some(fini) = parties.join_next().await {
            let fini = fini.unwrap();

            if let Err(ref err) = fini {
                println!("error {}", err);
            }

            assert!(fini.is_ok());

            let new_share = fini.unwrap();
            println!("PK {}", hex::encode(new_share.public_key().to_bytes()));

            new_shares.push(Arc::new(new_share));
        }

        // sign with party_0 and party_1 new key_shares
        let coord = SimpleMessageRelay::new();

        new_shares.sort_by_key(|share| share.party_id);
        let subset = &new_shares[0..2_usize];

        let mut parties: JoinSet<Result<_, _>> = JoinSet::new();
        for (setup, seed) in setup_dsg(None, subset, "m") {
            parties.spawn(run_dsg(setup, seed, coord.connect()));
        }

        while let Some(fini) = parties.join_next().await {
            let fini = fini.unwrap();

            if let Err(ref err) = fini {
                println!("error {err:?}");
            }
            let _fini = fini.unwrap();
        }
    }

    #[test]
    fn secret_types_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<Keyshare>();
        assert_zeroize_on_drop::<KeyshareForRefresh>();
    }

    #[test]
    fn refresh_ser_de() {
        let share = KeyshareForRefresh::new(
            vec![0, 0, 0, 0],
            2,
            ProjectivePoint::GENERATOR * Scalar::ONE,
            [0u8; 32],
            Some(Scalar::ONE),
            Some(x_i_list(4)),
            vec![1, 2],
            0,
        );

        let bytes = share.to_bytes();
        let share2 = KeyshareForRefresh::from_bytes(&bytes).unwrap();

        assert_eq!(share.rank_list, share2.rank_list);
        assert_eq!(share.threshold, share2.threshold);
        assert_eq!(share.public_key, share2.public_key);
        assert_eq!(share.root_chain_code, share2.root_chain_code);
        assert_eq!(share.s_i, share2.s_i);
        assert_eq!(share.x_i_list.is_some(), share2.x_i_list.is_some());
        let x_i_list = share.x_i_list.as_ref().unwrap();
        let x_i_list2 = share2.x_i_list.as_ref().unwrap();

        assert_eq!(x_i_list.len(), x_i_list2.len());

        for (x_i, x_i2) in x_i_list.iter().zip(x_i_list2.iter()) {
            assert_eq!(x_i.to_bytes(), x_i2.to_bytes());
        }

        assert_eq!(
            share.lost_keyshare_party_ids,
            share2.lost_keyshare_party_ids
        );
    }

    fn x_i_list(n: u64) -> Vec<NonZeroScalar> {
        (1..=n)
            .map(|i| NonZeroScalar::new(Scalar::from(i)).unwrap())
            .collect()
    }

    #[test]
    fn refresh_ser_de_lost_share() {
        let share = KeyshareForRefresh::from_lost_keyshare(
            vec![0, 0, 0],
            2,
            ProjectivePoint::GENERATOR,
            vec![1],
            1,
        );

        let share2 =
            KeyshareForRefresh::from_bytes(&share.to_bytes()).unwrap();

        assert_eq!(share2.party_id, 1);
        assert!(share2.s_i.is_none());
        assert!(share2.x_i_list.is_none());
        assert_eq!(share2.lost_keyshare_party_ids, vec![1]);
    }

    #[test]
    fn from_bytes_rejects_malformed() {
        let rank_list = vec![0u8, 0, 0];
        let pk = ProjectivePoint::GENERATOR;
        let x_i = x_i_list(3);

        let mk = |t: u8,
                  s_i: Option<Scalar>,
                  x: Option<Vec<NonZeroScalar>>,
                  lost: Vec<u8>,
                  id: u8| {
            KeyshareForRefresh::new(
                rank_list.clone(),
                t,
                pk,
                [7; 32],
                s_i,
                x,
                lost,
                id,
            )
        };

        let valid = mk(2, Some(Scalar::ONE), Some(x_i.clone()), vec![], 0);
        assert!(valid.validate().is_ok());
        let bytes = valid.to_bytes();
        assert!(KeyshareForRefresh::from_bytes(&bytes).is_some());

        // offset of the s_i presence flag:
        // party_id, len, ranks, threshold, public key, chain code
        let flag = 1 + 1 + rank_list.len() + 1 + 33 + 32;

        // non-canonical s_i must fail, not decode as a lost share
        let mut b = bytes.clone();
        b[flag + 1..flag + 33].fill(0xff);
        assert!(KeyshareForRefresh::from_bytes(&b).is_none());

        // unknown flag value
        let mut b = bytes.clone();
        b[flag] = 2;
        assert!(KeyshareForRefresh::from_bytes(&b).is_none());

        // trailing byte
        let mut b = bytes.clone();
        b.push(0);
        assert!(KeyshareForRefresh::from_bytes(&b).is_none());

        // truncated input
        for len in 0..bytes.len() {
            assert!(KeyshareForRefresh::from_bytes(&bytes[..len]).is_none());
        }

        // inconsistent fields: encodable, but rejected on decode
        let reject = |ks: KeyshareForRefresh| {
            assert!(ks.validate().is_err());
            assert!(KeyshareForRefresh::from_bytes(&ks.to_bytes()).is_none());
        };

        let one = Some(Scalar::ONE);
        // party_id >= n
        reject(mk(2, one, Some(x_i.clone()), vec![], 3));
        // threshold > n
        reject(mk(4, one, Some(x_i.clone()), vec![], 0));
        // threshold < 2
        reject(mk(1, one, Some(x_i.clone()), vec![], 0));
        // x_i_list.len() != n
        reject(mk(2, one, Some(x_i[..2].to_vec()), vec![], 0));
        // duplicate x_i
        reject(mk(2, one, Some(vec![x_i[0]; 3]), vec![], 0));
        // lost id out of range
        reject(mk(2, one, Some(x_i.clone()), vec![3], 0));
        // duplicate lost id
        reject(mk(2, None, None, vec![1, 1], 1));
        // too many lost shares to recover
        reject(mk(2, None, None, vec![0, 1], 1));
        // holds s_i but listed as lost
        reject(mk(2, one, Some(x_i.clone()), vec![0], 0));
        // no s_i and not listed as lost
        reject(mk(2, None, None, vec![], 0));
        // s_i without x_i_list
        reject(mk(2, one, None, vec![], 0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn run_rejects_inconsistent_share() {
        let coord = SimpleMessageRelay::new();
        let mut parties = JoinSet::new();

        // every party holds an inconsistent share: no s_i, not listed as lost
        let shares = (0..3u8)
            .map(|id| {
                KeyshareForRefresh::new(
                    vec![0, 0, 0],
                    2,
                    ProjectivePoint::GENERATOR,
                    [0; 32],
                    None,
                    None,
                    vec![],
                    id,
                )
            })
            .collect();

        for (setup, seed, share) in setup_key_refresh(2, 3, None, shares) {
            parties.spawn(run(setup, seed, coord.connect(), share));
        }

        while let Some(fini) = parties.join_next().await {
            assert!(matches!(
                fini.unwrap(),
                Err(KeygenError::InvalidKeyRefresh)
            ));
        }
    }
}
