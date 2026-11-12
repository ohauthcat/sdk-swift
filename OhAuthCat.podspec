Pod::Spec.new do |s|
  s.name         = "OhAuthCat"
  s.version      = "0.0.2"
  s.summary      = "OhAuthCat end-user sign-in for iOS and macOS."
  s.homepage     = "https://ohauthcat.com"
  s.documentation_url = "https://docs.ohauthcat.com"
  s.license      = { :type => "Proprietary", :file => "LICENSE" }
  s.author       = "OhAuthCat"
  s.platforms    = { :ios => "15.0", :osx => "12.0" }
  s.swift_version = "5.9"
  # Published from the public release repository github.com/oh-auth-cat/sdk-swift,
  # one release commit per version, tagged <version> (see RELEASING.md).
  s.source       = { :git => "https://github.com/oh-auth-cat/sdk-swift.git", :tag => s.version.to_s }
  s.source_files = "Sources/OhAuthCat/**/*.swift"
  s.frameworks   = "AuthenticationServices", "Security", "CryptoKit"
end
