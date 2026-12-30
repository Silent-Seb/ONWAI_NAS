//! Every typed information element: no octets make the decoder panic, and what decodes is written in a form that decodes to
//! the same value. The list is that of `crates/xtask/src/types.rs`; add a new type here too.

use std::collections::BTreeMap;

use onwai_nas::IeValue;

/// Inputs tried for each element.
const INPUTS: u64 = 20_000;

fn check<T: IeValue + PartialEq + std::fmt::Debug>(
    value: &[u8],
    failures: &mut BTreeMap<&'static str, String>,
) {
    let Ok(decoded) = T::decode(value) else {
        return;
    };
    let problem = match decoded.to_value() {
        Err(e) => format!("{value:02x?} decodes but is not written: {e}"),
        Ok(written) => match T::decode(&written) {
            Ok(again) if again == decoded => return,
            other => format!(
                "{value:02x?} is written as {written:02x?}, which reads as {other:?}, not {decoded:?}"
            ),
        },
    };
    failures
        .entry(std::any::type_name::<T>())
        .or_insert(problem);
}

/// xorshift64*: enough to vary the inputs, and the same ones in every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Short and long inputs, of arbitrary octets and of small ones, which make more valid lengths and codes.
    fn octets(&mut self) -> Vec<u8> {
        let length = [8, 24, 64][(self.next() % 3) as usize];
        let length = self.next() % length;
        let small = self.next().is_multiple_of(3);
        (0..length)
            .map(|_| {
                if small {
                    (self.next() >> 32) as u8 % 5
                } else {
                    (self.next() >> 32) as u8
                }
            })
            .collect()
    }
}

macro_rules! all {
    ($value:expr, $failures:expr; $($t:ty,)*) => { $( check::<$t>($value, $failures); )* };
}

#[test]
fn every_element_reads_what_it_writes() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut failures = BTreeMap::new();
    for _ in 0..INPUTS {
        let value = random.octets();
        all!(&value, &mut failures;
        onwai_nas::nas_5gs_ie::Abba,
        onwai_nas::nas_5gs_ie::AdditionalSecurityInformation,
        onwai_nas::nas_5gs_ie::AllowedSscMode,
        onwai_nas::nas_5gs_ie::AlternativeNssai,
        onwai_nas::nas_5gs_ie::AlwaysOnIndication,
        onwai_nas::nas_5gs_ie::AlwaysOnRequested,
        onwai_nas::nas_5gs_ie::AuthenticationFailureParameter,
        onwai_nas::nas_5gs_ie::AuthenticationParameterAutn,
        onwai_nas::nas_5gs_ie::AuthenticationParameterRand,
        onwai_nas::nas_5gs_ie::AuthenticationResponseParameter,
        onwai_nas::nas_5gs_ie::ConfigurationUpdateIndication,
        onwai_nas::nas_5gs_ie::CongestionReAttemptIndicator,
        onwai_nas::nas_5gs_ie::ControlPlaneServiceType,
        onwai_nas::nas_5gs_ie::DeregistrationType,
        onwai_nas::nas_5gs_ie::DnRequestContainer,
        onwai_nas::nas_5gs_ie::FivegmmCapability,
        onwai_nas::nas_5gs_ie::FivegmmCause,
        onwai_nas::nas_5gs_ie::FivegsDrxParameters,
        onwai_nas::nas_5gs_ie::FivegsIdentityType,
        onwai_nas::nas_5gs_ie::FivegsMobileIdentity,
        onwai_nas::nas_5gs_ie::FivegsNetworkFeatureSupport,
        onwai_nas::nas_5gs_ie::FivegsRegistrationResult,
        onwai_nas::nas_5gs_ie::FivegsRegistrationType,
        onwai_nas::nas_5gs_ie::FivegsUpdateType,
        onwai_nas::nas_5gs_ie::FivegsmCapability,
        onwai_nas::nas_5gs_ie::FivegsmCause,
        onwai_nas::nas_5gs_ie::FivegsmNetworkFeatureSupport,
        onwai_nas::nas_5gs_ie::ImeisvRequest,
        onwai_nas::nas_5gs_ie::IntegrityMaximumDataRate,
        onwai_nas::nas_5gs_ie::LadnIndication,
        onwai_nas::nas_5gs_ie::LadnInformation,
        onwai_nas::nas_5gs_ie::MaPduSessionInformation,
        onwai_nas::nas_5gs_ie::MappedEpsBearerContexts,
        onwai_nas::nas_5gs_ie::MappedNssai,
        onwai_nas::nas_5gs_ie::MaximumPacketFilters,
        onwai_nas::nas_5gs_ie::MicoIndication,
        onwai_nas::nas_5gs_ie::NasKeySetIdentifier,
        onwai_nas::nas_5gs_ie::NasSecurityAlgorithms,
        onwai_nas::nas_5gs_ie::NbN1DrxParameters,
        onwai_nas::nas_5gs_ie::NetworkSlicingIndication,
        onwai_nas::nas_5gs_ie::Nssai,
        onwai_nas::nas_5gs_ie::NssaiInclusionMode,
        onwai_nas::nas_5gs_ie::PayloadContainer,
        onwai_nas::nas_5gs_ie::PayloadContainerType,
        onwai_nas::nas_5gs_ie::PduAddress,
        onwai_nas::nas_5gs_ie::PduSessionIdentity2,
        onwai_nas::nas_5gs_ie::PduSessionType,
        onwai_nas::nas_5gs_ie::PriorityIndicator,
        onwai_nas::nas_5gs_ie::PsiBitmap,
        onwai_nas::nas_5gs_ie::QosFlowDescriptions,
        onwai_nas::nas_5gs_ie::QosRules,
        onwai_nas::nas_5gs_ie::RadioCapabilityIdDeletion,
        onwai_nas::nas_5gs_ie::ReAttemptIndicator,
        onwai_nas::nas_5gs_ie::ReactivationResultErrorCause,
        onwai_nas::nas_5gs_ie::RegistrationWaitRange,
        onwai_nas::nas_5gs_ie::RejectedNssai,
        onwai_nas::nas_5gs_ie::ReleaseAssistanceIndication,
        onwai_nas::nas_5gs_ie::RequestType,
        onwai_nas::nas_5gs_ie::S1UeSecurityCapability,
        onwai_nas::nas_5gs_ie::SNssai,
        onwai_nas::nas_5gs_ie::ServiceType,
        onwai_nas::nas_5gs_ie::SessionAmbr,
        onwai_nas::nas_5gs_ie::SmsIndication,
        onwai_nas::nas_5gs_ie::SnpnList,
        onwai_nas::nas_5gs_ie::SscMode,
        onwai_nas::nas_5gs_ie::TruncatedStmsiConfiguration,
        onwai_nas::nas_5gs_ie::UeOsId,
        onwai_nas::nas_5gs_ie::UePolicyClassmark,
        onwai_nas::nas_5gs_ie::UePolicyNetworkClassmark,
        onwai_nas::nas_5gs_ie::UePolicySectionManagementList,
        onwai_nas::nas_5gs_ie::UePolicySectionManagementResult,
        onwai_nas::nas_5gs_ie::UeSecurityCapability,
        onwai_nas::nas_5gs_ie::UeStatus,
        onwai_nas::nas_5gs_ie::UesUsageSetting,
        onwai_nas::nas_5gs_ie::UpsiList,
        onwai_nas::nas_5gs_ie::VpsUrspConfiguration,
        onwai_nas::nas_5gs_ie::AccessCategoryDefinitions,
        onwai_nas::nas_5gs_ie::ExtendedRejectedNssai,
        onwai_nas::nas_5gs_ie::CagInformationList,
        onwai_nas::nas_common::Apn,
        onwai_nas::nas_common::GprsTimer,
        onwai_nas::nas_common::GprsTimer2,
        onwai_nas::nas_common::GprsTimer3,
        onwai_nas::nas_common::PcoToNetwork,
        onwai_nas::nas_common::PcoToUe,
        onwai_nas::nas_common::PlmnId,
        onwai_nas::nas_common::info::DaylightSavingTime,
        onwai_nas::nas_common::info::EmergencyNumberList,
        onwai_nas::nas_common::info::ExtendedDrxParameters,
        onwai_nas::nas_common::info::ExtendedEmergencyNumberList,
        onwai_nas::nas_common::info::NetworkName,
        onwai_nas::nas_common::info::PlmnList,
        onwai_nas::nas_common::info::TimeZone,
        onwai_nas::nas_common::info::TimeZoneAndTime,
        onwai_nas::nas_common::small::AccessType,
        onwai_nas::nas_common::small::AdditionalInformationRequested,
        onwai_nas::nas_common::small::DsTtMacAddress,
        onwai_nas::nas_common::small::Extended5gmmCause,
        onwai_nas::nas_common::small::GenericMessageContainerType,
        onwai_nas::nas_common::small::HashMme,
        onwai_nas::nas_common::small::ImsiOffset,
        onwai_nas::nas_common::small::LcsIndicator,
        onwai_nas::nas_common::small::NbS1DrxParameter,
        onwai_nas::nas_common::small::PagingRestriction,
        onwai_nas::nas_common::small::PduSessionPairId,
        onwai_nas::nas_common::small::Rsn,
        onwai_nas::nas_common::small::ServingPlmnRateControl,
        onwai_nas::nas_common::small::UeDsTtResidenceTime,
        onwai_nas::nas_common::small::UeRadioCapabilityId,
        onwai_nas::nas_common::small::UeRequestType,
        onwai_nas::nas_common::tai::ServiceAreaList::<3>,
        onwai_nas::nas_common::tai::Tai5gs,
        onwai_nas::nas_common::tai::TaiEps,
        onwai_nas::nas_common::tai::TaiList::<2>,
        onwai_nas::nas_common::tai::TaiList::<3>,
        onwai_nas::nas_common::tft::Tft,
        onwai_nas::nas_eps_ie::AdditionalUpdateResult,
        onwai_nas::nas_eps_ie::AdditionalUpdateType,
        onwai_nas::nas_eps_ie::ApnAmbr,
        onwai_nas::nas_eps_ie::AuthenticationResponseParameter,
        onwai_nas::nas_eps_ie::Autn,
        onwai_nas::nas_eps_ie::Auts,
        onwai_nas::nas_eps_ie::ControlPlaneServiceType,
        onwai_nas::nas_eps_ie::CsfbResponse,
        onwai_nas::nas_eps_ie::DetachType,
        onwai_nas::nas_eps_ie::EmmCause,
        onwai_nas::nas_eps_ie::EpsAttachResult,
        onwai_nas::nas_eps_ie::EpsAttachType,
        onwai_nas::nas_eps_ie::EpsBearerContextStatus,
        onwai_nas::nas_eps_ie::EpsMobileIdentity,
        onwai_nas::nas_eps_ie::EpsNetworkFeatureSupport,
        onwai_nas::nas_eps_ie::EpsQos,
        onwai_nas::nas_eps_ie::EpsUpdateResult,
        onwai_nas::nas_eps_ie::EpsUpdateType,
        onwai_nas::nas_eps_ie::EsmCause,
        onwai_nas::nas_eps_ie::EsmInformationTransferFlag,
        onwai_nas::nas_eps_ie::ExtendedApnAmbr,
        onwai_nas::nas_eps_ie::GutiType,
        onwai_nas::nas_eps_ie::IdentityType2,
        onwai_nas::nas_eps_ie::ImeisvRequest,
        onwai_nas::nas_eps_ie::LinkedEpsBearerIdentity,
        onwai_nas::nas_eps_ie::LlcSapi,
        onwai_nas::nas_eps_ie::LocationAreaIdentification,
        onwai_nas::nas_eps_ie::MobileIdentity,
        onwai_nas::nas_common::small::MobileStationClassmark2,
        onwai_nas::nas_eps_ie::DrxParameter,
        onwai_nas::nas_5gs_ie::Aun3DeviceSecurityKey,
        onwai_nas::nas_5gs_ie::EcnMarkingRules,
        onwai_nas::nas_5gs_ie::FeatureAuthorizationIndication,
        onwai_nas::nas_5gs_ie::Nid,
        onwai_nas::nas_common::ciphering::FivegsCipheringKeyData,
        onwai_nas::nas_common::ciphering::EpsCipheringKeyData,
        onwai_nas::nas_5gs_ie::N3qaiList,
        onwai_nas::nas_5gs_ie::DelayBudgetList,
        onwai_nas::nas_5gs_ie::UrspEnforcementReports,
        onwai_nas::nas_5gs_ie::ProtocolDescriptionList,
        onwai_nas::nas_5gs_ie::Non3gppDeviceInformation,
        nas_atsss::container::AtsssContainer,
        onwai_nas::nas_eps_ie::SfSatelliteOperation,
        onwai_nas::nas_eps_ie::EpsRemoteUeContextList,
        onwai_nas::nas_eps_ie::QualityOfService,
        onwai_nas::nas_5gs_ie::ServiceLevelAaContainer,
        onwai_nas::nas_5gs_ie::CiotSmallData,
        onwai_nas::nas_5gs_ie::SorTransparentContainer,
        onwai_nas::nas_5gs_ie::RelayKeyRequest,
        onwai_nas::nas_5gs_ie::RelayKeyResponse,
        onwai_nas::nas_5gs_ie::N3iwfIdentifier,
        onwai_nas::nas_5gs_ie::TnanInformation,
        onwai_nas::nas_5gs_ie::Type6Container,
        onwai_nas::nas_5gs_ie::RemoteUeContextList,
        onwai_nas::nas_5gs_ie::RequestedMbsContainer,
        onwai_nas::nas_5gs_ie::ReceivedMbsContainer,
        onwai_nas::nas_5gs_ie::NssrgInformation,
        onwai_nas::nas_5gs_ie::ExtendedCagInformation,
        onwai_nas::nas_5gs_ie::NsagInformation,
        onwai_nas::nas_5gs_ie::ExtendedLadnInformation,
        onwai_nas::nas_5gs_ie::SliceLocationValidity,
        onwai_nas::nas_5gs_ie::SliceTimeValidity,
        onwai_nas::nas_5gs_ie::PartialNssai,
        onwai_nas::nas_5gs_ie::OnDemandNssai,
        onwai_nas::nas_common::structured::AccessTechnologyUtilizationControl,
        onwai_nas::nas_common::structured::CallingPartyNumber,
        onwai_nas::nas_common::structured::EmergencySmsNumber,
        onwai_nas::nas_common::structured::HeaderCompressionConfiguration,
        onwai_nas::nas_common::structured::SupportedCodecList,
        onwai_nas::nas_common::structured::UnavailabilityConfiguration,
        onwai_nas::nas_common::structured::UnavailabilityInformation,
        onwai_nas::nas_eps_ie::ExtendedQos,
        onwai_nas::nas_eps_ie::N1UeNetworkCapability,
        onwai_nas::nas_eps_ie::PkmfAddress,
        onwai_nas::nas_eps_ie::TransactionIdentifier,
        onwai_nas::nas_common::records::AdditionalConfigurationIndication,
        onwai_nas::nas_common::records::AdditionalRequestResult,
        onwai_nas::nas_common::records::Aun3Indication,
        onwai_nas::nas_common::records::CipheringKeySequenceNumber,
        onwai_nas::nas_common::records::ConnectivityType,
        onwai_nas::nas_common::records::ControlPlaneOnlyIndication,
        onwai_nas::nas_common::records::DcnId,
        onwai_nas::nas_common::records::DeviceProperties,
        onwai_nas::nas_common::records::EthernetHeaderCompression,
        onwai_nas::nas_common::records::ExtendedEmmCause,
        onwai_nas::nas_common::records::HeaderCompressionStatus,
        onwai_nas::nas_common::records::LpWusStatus,
        onwai_nas::nas_common::records::N5gcIndication,
        onwai_nas::nas_common::records::NetworkPolicy,
        onwai_nas::nas_common::records::NetworkResourceIdentifier,
        onwai_nas::nas_common::records::Non3gppNwProvidedPolicies,
        onwai_nas::nas_common::records::Non3gppPathSwitchingIndication,
        onwai_nas::nas_common::records::Non3gppPathSwitchingInformation,
        onwai_nas::nas_common::records::PTmsiSignature,
        onwai_nas::nas_common::records::PagingAssistanceInformation,
        onwai_nas::nas_common::records::PagingIdentity,
        onwai_nas::nas_common::records::PayloadContainerInformation,
        onwai_nas::nas_common::records::ProseRelayTransactionIdentity,
        onwai_nas::nas_common::records::RadioCapabilityIdRequest,
        onwai_nas::nas_common::records::RadioCapabilityUpdateNeeded,
        onwai_nas::nas_common::records::RanTimingSynchronization,
        onwai_nas::nas_common::records::SsCode,
        onwai_nas::nas_common::records::UeInformationRequest,
        onwai_nas::nas_common::records::WlanOffloadAcceptability,
        onwai_nas::nas_eps_ie::MsNetworkCapability,
        onwai_nas::nas_eps_ie::MsNetworkFeatureSupport,
        onwai_nas::nas_eps_ie::UeAdditionalSecurityCapability,
        onwai_nas::nas_eps_ie::NasKeySetIdentifier,
        onwai_nas::nas_eps_ie::NasSecurityAlgorithms,
        onwai_nas::nas_eps_ie::Nonce,
        onwai_nas::nas_eps_ie::NotificationIndicator,
        onwai_nas::nas_eps_ie::PacketFlowIdentifier,
        onwai_nas::nas_eps_ie::PdnAddress,
        onwai_nas::nas_eps_ie::PdnType,
        onwai_nas::nas_eps_ie::RadioCapabilityIdAvailability,
        onwai_nas::nas_eps_ie::RadioPriority,
        onwai_nas::nas_eps_ie::Rand,
        onwai_nas::nas_eps_ie::ReAttemptIndicator,
        onwai_nas::nas_eps_ie::ReleaseAssistanceIndication,
        onwai_nas::nas_eps_ie::RequestType,
        onwai_nas::nas_eps_ie::ServiceType,
        onwai_nas::nas_eps_ie::SmsServicesStatus,
        onwai_nas::nas_eps_ie::TmsiStatus,
        onwai_nas::nas_eps_ie::UeNetworkCapability,
        onwai_nas::nas_eps_ie::UeSecurityCapability,
        onwai_nas::nas_eps_ie::VoiceDomainPreference,
        );
    }
    let list: Vec<String> = failures
        .iter()
        .map(|(name, problem)| format!("{name}: {problem}"))
        .collect();
    assert!(
        list.is_empty(),
        "{} elements:\n{}",
        list.len(),
        list.join("\n")
    );
}
