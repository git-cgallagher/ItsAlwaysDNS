import Foundation
import NetworkExtension

// System extension entry point: register with the Network Extension framework, which then
// instantiates DNSProxyProvider (Info.plist NEProviderClasses) when the DNS proxy is enabled.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
