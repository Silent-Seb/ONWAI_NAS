//! UE and network capabilities (clauses 9.9.3.8, 9.9.3.12A, 9.9.3.20, 9.9.3.20A, 9.9.3.34, 9.9.3.36, 9.9.3.53).

use nas_common::bits_ie;
use nas_wire::{Error, IeValue, Writer};

bits_ie!(
    /// UE network capability (clause 9.9.3.34): octets 1 and 2 the EPS algorithms, 3 and 4 the UMTS algorithms.
    UeNetworkCapability, {
        EPS_UPIP = (1, 1) => "EPS user plane integrity protection",
        UCS2 = (3, 8) => "UCS2",
        NF = (4, 1) => "notification procedure",
        SRVCC_1X = (4, 2) => "1xSRVCC",
        LCS = (4, 3) => "location services notification",
        LPP = (4, 4) => "LPP",
        ACC_CSFB = (4, 5) => "access class control for CSFB",
        H245_ASH = (4, 6) => "H.245 after SRVCC handover",
        PROSE = (4, 7) => "ProSe",
        PROSE_DD = (4, 8) => "ProSe direct discovery",
        PROSE_DC = (5, 1) => "ProSe direct communication",
        PROSE_RELAY = (5, 2) => "ProSe UE-to-network relay",
        CP_CIOT = (5, 3) => "control plane CIoT EPS optimization",
        UP_CIOT = (5, 4) => "user plane CIoT EPS optimization",
        S1U_DATA = (5, 5) => "S1-U data transfer",
        ERW_OPDN = (5, 6) => "EMM-REGISTERED without PDN connection",
        HC_CP_CIOT = (5, 7) => "header compression for control plane CIoT",
        EPCO = (5, 8) => "extended protocol configuration options",
        MULTIPLE_DRB = (6, 1) => "multiple DRBs",
        V2X_PC5 = (6, 2) => "V2X over E-UTRA PC5",
        RESTRICT_EC = (6, 3) => "restriction on enhanced coverage",
        CP_BACKOFF = (6, 4) => "control plane data back-off",
        DCNR = (6, 5) => "dual connectivity with NR",
        N1_MODE = (6, 6) => "N1 mode",
        SGC = (6, 7) => "service gap control",
        BEARERS_15 = (6, 8) => "15 EPS bearer contexts",
        RACS = (7, 1) => "UE radio capability ID",
        WUSA = (7, 2) => "wake-up signal assistance",
        CP_MT_EDT = (7, 3) => "control plane MT early data transmission",
        UP_MT_EDT = (7, 4) => "user plane MT early data transmission",
        V2X_NR_PC5 = (7, 5) => "V2X over NR PC5",
        NCR = (7, 6) => "NAS signalling connection release",
        PIV = (7, 7) => "paging indication for voice services",
        RPR = (7, 8) => "reject paging request",
        PR = (8, 1) => "paging restriction",
        PTCC = (8, 2) => "paging timing collision control",
        EDC = (8, 3) => "enhanced discontinuous coverage",
        RCLIN = (8, 4) => "RCLIN",
        ATUC = (8, 5) => "access technology utilization control",
        SFSO = (8, 6) => "store and forward satellite operation",
        OHR_CP_CIOT = (8, 7) => "control plane CIoT with overhead reduction",
        MINT_EPS = (8, 8) => "minimization of service interruption",
        NON_SAT_LSP = (9, 1) => "non-satellite LSP",
    }
);

/// Algorithm n (0 to 7) is bit 8 - n of its octet.
fn algorithm(octets: &[u8], octet: usize, n: u8) -> bool {
    n < 8 && octets.get(octet).is_some_and(|o| o & (0x80 >> n) != 0)
}

impl UeNetworkCapability {
    pub fn supports_eea(&self, n: u8) -> bool {
        algorithm(&self.0, 0, n)
    }

    /// EIA7 shares its place with nothing: bit 1 of the second octet is EPS-UPIP.
    pub fn supports_eia(&self, n: u8) -> bool {
        n < 7 && algorithm(&self.0, 1, n)
    }
}

bits_ie!(
    /// UE security capability (clause 9.9.3.36): the EPS algorithms, then optionally the UMTS and GPRS ones.
    UeSecurityCapability, {
        EPS_UPIP = (1, 1) => "EPS user plane integrity protection",
    }
);

impl UeSecurityCapability {
    pub fn supports_eea(&self, n: u8) -> bool {
        algorithm(&self.0, 0, n)
    }

    pub fn supports_eia(&self, n: u8) -> bool {
        n < 7 && algorithm(&self.0, 1, n)
    }
}

bits_ie!(
    /// EPS network feature support (clause 9.9.3.12A).
    EpsNetworkFeatureSupport, {
        IMS_VOPS = (0, 1) => "IMS voice over PS session",
        EMC_BS = (0, 2) => "emergency bearer services",
        EPC_LCS = (0, 3) => "location services in EPC",
        ESR_PS = (0, 6) => "extended service request for packet services",
        ERW_OPDN = (0, 7) => "EMM-REGISTERED without PDN connection",
        CP_CIOT = (0, 8) => "control plane CIoT EPS optimization",
        UP_CIOT = (1, 1) => "user plane CIoT EPS optimization",
        S1U_DATA = (1, 2) => "S1-U data transfer",
        HC_CP_CIOT = (1, 3) => "header compression for control plane CIoT",
        EPCO = (1, 4) => "extended protocol configuration options",
        RESTRICT_EC = (1, 5) => "restriction on enhanced coverage",
        RESTRICT_DCNR = (1, 6) => "restriction on dual connectivity with NR",
        IWK_N26 = (1, 7) => "interworking without N26",
        BEARERS_15 = (1, 8) => "15 EPS bearer contexts",
        NCR = (2, 1) => "NAS signalling connection release",
        PIV = (2, 2) => "paging indication for voice services",
        RPR = (2, 3) => "reject paging request",
        PR = (2, 4) => "paging restriction",
        PTCC = (2, 5) => "paging timing collision control",
        EDC = (2, 6) => "enhanced discontinuous coverage",
        OHR_CP_CIOT = (2, 7) => "control plane CIoT with overhead reduction",
        MO_SMS2ERC = (2, 8) => "MO SMS to emergency response centre",
    }
);

/// DRX parameter (TS 24.008 clause 10.5.5.6, referred to by TS 24.301 clause 9.9.3.8): two octets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DrxParameter {
    /// SPLIT PG CYCLE CODE.
    pub split_pg_cycle_code: u8,
    /// CN specific DRX cycle length coefficient and DRX value for S1 mode, 4 bits.
    pub cn_specific_drx: u8,
    pub split_on_ccch: bool,
    /// Non-DRX timer, 3 bits.
    pub non_drx_timer: u8,
}

impl DrxParameter {
    /// The DRX cycle T of S1 mode; `None` if the UE did not specify one (values other than 6 to 9).
    pub fn s1_drx_cycle(&self) -> Option<u16> {
        (6..=9)
            .contains(&self.cn_specific_drx)
            .then(|| 1 << (self.cn_specific_drx - 1))
    }
}

impl IeValue for DrxParameter {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let [code, second] = *value else {
            return Err(Error::Length {
                what: "DRX parameter",
                length: value.len(),
            });
        };
        Ok(Self {
            split_pg_cycle_code: code,
            cn_specific_drx: second >> 4,
            split_on_ccch: second & 0x08 != 0,
            non_drx_timer: second & 0x07,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.cn_specific_drx > 0x0F || self.non_drx_timer > 7 {
            return Err(Error::Invalid {
                what: "DRX parameter",
            });
        }
        w.u8(self.split_pg_cycle_code);
        w.u8(self.cn_specific_drx << 4 | u8::from(self.split_on_ccch) << 3 | self.non_drx_timer);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            split_pg_cycle_code: 10,
            cn_specific_drx: 7,
            split_on_ccch: false,
            non_drx_timer: 2,
        }
    }
}

bits_ie!(
    /// MS network capability (TS 24.008 clause 10.5.5.12, referred to by TS 24.301 clause 9.9.3.20): 2 to 8 octets. The first field of
    /// its bit string is bit 8 of the first octet.
    MsNetworkCapability, {
        GEA1 = (0, 8) => "GEA/1",
        SM_DEDICATED = (0, 7) => "MT SMS via CS domain",
        SM_GPRS = (0, 6) => "MT SMS via PS domain",
        UCS2 = (0, 5) => "no preference for the default alphabet over UCS2",
        SOLSA = (0, 2) => "SoLSA",
        REVISION_R99 = (0, 1) => "R99 or later",
        PFC = (1, 8) => "BSS packet flow procedures",
        GEA2 = (1, 7) => "GEA/2",
        GEA3 = (1, 6) => "GEA/3",
        GEA4 = (1, 5) => "GEA/4",
        GEA5 = (1, 4) => "GEA/5",
        GEA6 = (1, 3) => "GEA/6",
        GEA7 = (1, 2) => "GEA/7",
        LCS_VA = (1, 1) => "location request notification via PS domain",
        HO_TO_UTRAN_IU = (2, 8) => "PS handover from GERAN to UTRAN Iu mode",
        HO_TO_E_UTRAN_S1 = (2, 7) => "PS handover from GERAN to E-UTRAN S1 mode",
        EMM_COMBINED = (2, 6) => "EMM combined procedures",
        ISR = (2, 5) => "ISR",
        SRVCC = (2, 4) => "SRVCC to GERAN/UTRAN",
        EPC = (2, 3) => "EPC",
        NF = (2, 2) => "notification procedure",
        GERAN_SHARING = (2, 1) => "GERAN network sharing",
        UPIP = (3, 8) => "user plane integrity protection",
        GIA4 = (3, 7) => "GIA/4",
        GIA5 = (3, 6) => "GIA/5",
        GIA6 = (3, 5) => "GIA/6",
        GIA7 = (3, 4) => "GIA/7",
        EPCO = (3, 3) => "extended protocol configuration options",
        RESTRICT_EC = (3, 2) => "restriction on enhanced coverage",
        DCNR = (3, 1) => "dual connectivity of E-UTRA with NR",
    }
);

impl MsNetworkCapability {
    /// SS screening indicator, bits 4 and 3 of the first octet.
    pub fn ss_screening_indicator(&self) -> Option<u8> {
        self.0.first().map(|o| o >> 2 & 0b11)
    }
}

bits_ie!(
    /// UE additional security capability (clause 9.9.3.53): two octets of 5GS encryption algorithms, then two of integrity algorithms,
    /// algorithm 0 in bit 8 of the first of each pair.
    UeAdditionalSecurityCapability,
    {}
);

impl UeAdditionalSecurityCapability {
    /// 5G-EA`n`, `n` from 0 to 15.
    pub fn supports_5g_ea(&self, n: u8) -> bool {
        n < 16
            && self.has(nas_common::Bit {
                octet: usize::from(n / 8),
                bit: 8 - n % 8,
            })
    }

    /// 5G-IA`n`, `n` from 0 to 15.
    pub fn supports_5g_ia(&self, n: u8) -> bool {
        n < 16
            && self.has(nas_common::Bit {
                octet: 2 + usize::from(n / 8),
                bit: 8 - n % 8,
            })
    }
}

/// MS network feature support (TS 24.008 clause 10.5.1.15, referred to by TS 24.301 clause 9.9.3.20A): a half octet, bits 4 to 2 spare.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct MsNetworkFeatureSupport {
    pub extended_periodic_timers: bool,
}

impl IeValue for MsNetworkFeatureSupport {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let octet = value.first().ok_or(Error::Length {
            what: "MS network feature support",
            length: 0,
        })?;
        Ok(Self {
            extended_periodic_timers: octet & 1 != 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.extended_periodic_timers));
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            extended_periodic_timers: true,
        }
    }
}

#[cfg(test)]
mod radio_capability_tests {
    use super::*;

    fn round_trip<T: IeValue>(octets: &[u8]) -> T {
        let value = T::decode(octets).unwrap();
        let mut w = Writer::new();
        value.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
        value
    }

    #[test]
    fn drx_parameter() {
        // code 10; coefficient 7, split on CCCH supported, non-DRX timer 2
        let v: DrxParameter = round_trip(&[0x0A, 0x7A]);
        assert_eq!(
            (
                v.split_pg_cycle_code,
                v.cn_specific_drx,
                v.split_on_ccch,
                v.non_drx_timer
            ),
            (10, 7, true, 2)
        );
        assert_eq!(v.s1_drx_cycle(), Some(64));
        assert_eq!(DrxParameter::default().s1_drx_cycle(), None);
        assert!(DrxParameter::decode(&[1]).is_err());
    }

    #[test]
    fn ms_network_capability() {
        let v: MsNetworkCapability = round_trip(&[0x65, 0xE0, 0x24]);
        let set: Vec<_> = v.names().collect();
        assert_eq!(
            set,
            [
                "MT SMS via CS domain",
                "MT SMS via PS domain",
                "R99 or later",
                "BSS packet flow procedures",
                "GEA/2",
                "GEA/3",
                "EMM combined procedures",
                "EPC",
            ]
        );
        assert_eq!(v.ss_screening_indicator(), Some(1));
    }

    #[test]
    fn additional_security_capability() {
        let v: UeAdditionalSecurityCapability = round_trip(&[0xA0, 0x01, 0x40, 0x80]);
        let ea: Vec<u8> = (0..20).filter(|&n| v.supports_5g_ea(n)).collect();
        let ia: Vec<u8> = (0..20).filter(|&n| v.supports_5g_ia(n)).collect();
        assert_eq!((ea, ia), (vec![0, 2, 15], vec![1, 8]));
    }

    #[test]
    fn network_feature_support() {
        let v: MsNetworkFeatureSupport = round_trip(&[0x01]);
        assert!(v.extended_periodic_timers);
    }
}
