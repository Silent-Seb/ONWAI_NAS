//! Capability and feature elements: fields of named bits.

use nas_common::bits_ie;

bits_ie!(
    /// 5GMM capability (clause 9.11.3.1).
    FivegmmCapability, {
        SGC = (0, 8) => "SGC",
        C5G_IPHC_CP_CIOT = (0, 7) => "5G-IPHC-CP CIoT",
        N3_DATA = (0, 6) => "N3 data",
        C5G_CP_CIOT = (0, 5) => "5G-CP CIoT",
        RESTRICTEC = (0, 4) => "RestrictEC",
        LPP = (0, 3) => "LPP",
        HO_ATTACH = (0, 2) => "HO attach",
        S1_MODE = (0, 1) => "S1 mode",
        RACS = (1, 8) => "RACS",
        NSSAA = (1, 7) => "NSSAA",
        C5G_LCS = (1, 6) => "5G-LCS",
        V2XCNPC5 = (1, 5) => "V2XCNPC5",
        V2XCEPC5 = (1, 4) => "V2XCEPC5",
        V2X_UU = (1, 3) => "V2X-Uu",
        C5G_UP_CIOT = (1, 2) => "5G-UP CIoT",
        C5GSRVCC = (1, 1) => "5GSRVCC",
        C5G_PROSE_L2RELAY = (2, 8) => "5G ProSe-l2relay",
        C5G_PROSE_DC = (2, 7) => "5G ProSe-dc",
        C5G_PROSE_DD = (2, 6) => "5G ProSe-dd",
        ER_NSSAI = (2, 5) => "ER-NSSAI",
        C5G_EHC_CP_CIOT = (2, 4) => "5G-EHC-CP CIoT",
        MULTIPLEUP = (2, 3) => "multipleUP",
        WUSA = (2, 2) => "WUSA",
        CAG = (2, 1) => "CAG",
        PR = (3, 8) => "PR",
        RPR = (3, 7) => "RPR",
        PIV = (3, 6) => "PIV",
        NCR = (3, 5) => "NCR",
        NR_PSSI = (3, 4) => "NR-PSSI",
        C5G_PROSE_L3RMT = (3, 3) => "5G ProSe-l3rmt",
        C5G_PROSE_L2RMT = (3, 2) => "5G ProSe-l2rmt",
        C5G_PROSE_L3RELAY = (3, 1) => "5G ProSe-l3relay",
        MPSIU = (4, 8) => "MPSIU",
        UAS = (4, 7) => "UAS",
        NSAG = (4, 6) => "NSAG",
        EX_CAG = (4, 5) => "Ex-CAG",
        SSNPNSI = (4, 4) => "SSNPNSI",
        EVENTNOTIFICATION = (4, 3) => "EventNotification",
        MINT = (4, 2) => "MINT",
        NSSRG = (4, 1) => "NSSRG",
        SBTS = (5, 8) => "SBTS",
        NSR = (5, 7) => "NSR",
        LADN_DS = (5, 6) => "LADN-DS",
        RAN_TIMING = (5, 5) => "RAN timing",
        ECI = (5, 4) => "ECI",
        ESI = (5, 3) => "ESI",
        RCMAN = (5, 2) => "RCMAN",
        RCMAP = (5, 1) => "RCMAP",
        C5G_PROSE_L2END = (6, 8) => "5G ProSe-l2end",
        C5G_PROSE_L3U2U_RELAY = (6, 7) => "5G ProSe-l3U2U relay",
        C5G_PROSE_L2U2U_RELAY = (6, 6) => "5G ProSe-l2U2U relay",
        RSLPS = (6, 5) => "RSLPS",
        SBNS = (6, 4) => "SBNS",
        UN_PER = (6, 3) => "UN-PER",
        A2XNPC5 = (6, 2) => "A2XNPC5",
        A2XEPC5 = (6, 1) => "A2XEPC5",
        A2X_UU = (7, 8) => "A2X-Uu",
        SLVI = (7, 7) => "SLVI",
        TEMPNS = (7, 6) => "TempNS",
        SUPL = (7, 5) => "SUPL",
        LCS_UPP = (7, 4) => "LCS-UPP",
        PNS = (7, 3) => "PNS",
        RSLP = (7, 2) => "RSLP",
        C5G_PROSE_L3END = (7, 1) => "5G ProSe-l3end",
        LP_WUSPSAI_SI = (8, 8) => "LP-WUSPSAI-SI",
        ATUC = (8, 7) => "ATUC",
        RSLPPU = (8, 6) => "RSLPPU",
        RSLPVU = (8, 5) => "RSLPVU",
        NSUC = (8, 4) => "NSUC",
        RSLPL = (8, 3) => "RSLPL",
        NVL_SATNR = (8, 2) => "NVL-SATNR",
        MCSIU = (8, 1) => "MCSIU",
        LWD = (9, 8) => "LWD",
        EF5L = (9, 7) => "EF5L",
        MINT_EPS = (9, 6) => "MINT-EPS",
        C5G_PROSE_L2IMRELAY = (9, 5) => "5G ProSe-L2IMrelay",
        C5G_PROSE_L3IMRELAY = (9, 4) => "5G ProSe-L3IMrelay",
        MLCSUP = (9, 3) => "MLCSUP",
        C5G_PROSE_MCI = (9, 2) => "5G ProSe-MCI",
        OPHPAE = (9, 1) => "OPHPAE",
        LCSCDL = (10, 4) => "LCSCDL",
        AIOTUR = (10, 3) => "AIoTUR",
        NSSAA_EPC = (10, 2) => "NSSAA-EPC",
        NONSATLSP = (10, 1) => "NonSATLSP",
    }
);

bits_ie!(
    /// 5GS network feature support (clause 9.11.3.5). EMC is bits 3 and 4, EMF bits 5 and 6 of the first octet, RestrictEC bits
    /// 3 and 4 of the second; see the accessors.
    FivegsNetworkFeatureSupport, {
        MPSI = (0, 8) => "MPSI",
        IWK_N26 = (0, 7) => "IWK N26",
        IMS_VOPS_N3GPP = (0, 2) => "IMS-VoPS-N3GPP",
        IMS_VOPS_3GPP = (0, 1) => "IMS-VoPS-3GPP",
        C5G_UP_CIOT = (1, 8) => "5G-UP CIoT",
        C5G_IPHC_CP_CIOT = (1, 7) => "5G-IPHC-CP CIoT",
        N3_DATA = (1, 6) => "N3 data",
        C5G_CP_CIOT = (1, 5) => "5G-CP CIoT",
        MCSI = (1, 2) => "MCSI",
        EMCN3 = (1, 1) => "EMCN3",
        UN_PER = (2, 8) => "UN-PER",
        PR = (2, 7) => "PR",
        RPR = (2, 6) => "RPR",
        PIV = (2, 5) => "PIV",
        NCR = (2, 4) => "NCR",
        C5G_EHC_CP_CIOT = (2, 3) => "5G-EHC-CP CIoT",
        ATS_IND = (2, 2) => "ATS-IND",
        C5G_LCS = (2, 1) => "5G-LCS",
        EF5L = (3, 6) => "EF5L",
        MLCSUP = (3, 5) => "MLCSUP",
        RSLP = (3, 4) => "RSLP",
        SUPL = (3, 3) => "SUPL",
        LCS_UPP = (3, 2) => "LCS-UPP",
        NAPS = (3, 1) => "NAPS",
    }
);

impl FivegsNetworkFeatureSupport {
    fn field(&self, octet: usize, shift: u8) -> u8 {
        self.0.get(octet).map_or(0, |o| o >> shift & 0x03)
    }
    /// Emergency service support over 3GPP access.
    pub fn emc(&self) -> u8 {
        self.field(0, 2)
    }
    /// Emergency services fallback over 3GPP access.
    pub fn emf(&self) -> u8 {
        self.field(0, 4)
    }
    /// Restriction on enhanced coverage.
    pub fn restrict_ec(&self) -> u8 {
        self.field(1, 2)
    }
}

/// Algorithm support of one octet: bit 8 is algorithm 0, bit 1 algorithm 7.
fn algorithm(value: &[u8], octet: usize, number: u8) -> bool {
    number < 8 && value.get(octet).is_some_and(|o| o & (0x80 >> number) != 0)
}

bits_ie!(
    /// UE security capability (clause 9.11.3.54): 5G-EA, 5G-IA and, if present, the EPS EEA and EIA octets.
    UeSecurityCapability,
    {}
);

impl UeSecurityCapability {
    /// From the algorithm numbers supported for 5GS ciphering and integrity.
    pub fn new(ea: &[u8], ia: &[u8]) -> Self {
        let mask = |list: &[u8]| {
            list.iter()
                .filter(|&&n| n < 8)
                .fold(0, |m, &n| m | 0x80 >> n)
        };
        Self(vec![mask(ea), mask(ia)])
    }
    pub fn supports_ea(&self, n: u8) -> bool {
        algorithm(&self.0, 0, n)
    }
    pub fn supports_ia(&self, n: u8) -> bool {
        algorithm(&self.0, 1, n)
    }
    pub fn supports_eea(&self, n: u8) -> bool {
        algorithm(&self.0, 2, n)
    }
    pub fn supports_eia(&self, n: u8) -> bool {
        algorithm(&self.0, 3, n)
    }
}

bits_ie!(
    /// S1 UE security capability (clause 9.11.3.48A, coded as TS 24.301 clause 9.9.3.36): EEA, EIA, then optionally UEA, UIA.
    S1UeSecurityCapability,
    {}
);

impl S1UeSecurityCapability {
    pub fn supports_eea(&self, n: u8) -> bool {
        algorithm(&self.0, 0, n)
    }
    pub fn supports_eia(&self, n: u8) -> bool {
        algorithm(&self.0, 1, n)
    }
}
