//! UE and network capabilities (clauses 9.9.3.12A, 9.9.3.34, 9.9.3.36).

use nas_common::bits_ie;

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
