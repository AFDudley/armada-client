require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'ArmadaEnclaveModule'
  s.version        = package['version']
  s.summary        = 'Native Secure Enclave key-wrap and App Attest bridge for @armada-client/enclave-module (AC-014/015/016/025).'
  s.description    = 'Wraps a 32-byte secret through the iOS Secure Enclave (SEKeyWrap) and exposes optional DCAppAttestService peer attestation (AppAttestPeer) as an Expo native module (ENAVEnclaveModule).'
  s.license        = package['license'] || 'UNLICENSED'
  s.author         = package['author'] || 'Armada'
  s.homepage       = package['homepage'] || 'https://github.com/armada-client/armada-client'
  s.platforms      = {
    :ios => '15.1'
  }
  s.swift_version  = '5.9'
  s.source         = { git: 'https://github.com/armada-client/armada-client.git' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  # Swift/Objective-C compatibility
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }

  s.source_files = '**/*.{h,m,swift}'
end
