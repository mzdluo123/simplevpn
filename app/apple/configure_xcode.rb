#!/usr/bin/env ruby
# Adds the tunnel to the Flutter projects of iOS and macOS. Running it again changes nothing, so
# edit this file instead of the targets in Xcode.
#
#   gem install --user-install xcodeproj
#   ruby app/apple/configure_xcode.rb
require 'xcodeproj'

Objects = Xcodeproj::Project::Object
APP = File.expand_path('..', __dir__)
BUNDLE_ID = 'com.rainchan.simplevpn.PacketTunnel'

SHARED = %w[Shared/CoreString.swift Shared/ProfileStore.swift Shared/ProviderMessage.swift].freeze
APP_ONLY = %w[Shared/TunnelApi.g.swift Shared/TunnelHostApi.swift Shared/TunnelManager.swift].freeze
PROVIDER = %w[
  PacketTunnel/NetworkTracker.swift
  PacketTunnel/PacketTunnelProvider.swift
  PacketTunnel/PacketWriter.swift
  PacketTunnel/PowerState.swift
  PacketTunnel/TunnelCore.swift
].freeze
FRAMEWORK = 'Frameworks/Tunnel.xcframework'

EXTENSION = {
  'CLANG_ENABLE_MODULES' => 'YES',
  'DEAD_CODE_STRIPPING' => 'YES',
  'INFOPLIST_FILE' => 'PacketTunnel/Info.plist',
  'PRODUCT_BUNDLE_IDENTIFIER' => BUNDLE_ID,
  'SKIP_INSTALL' => 'YES',
  'SWIFT_VERSION' => '5.0'
}.freeze

# Developer ID needs manual signing: Xcode's automatic signing only knows the entitlements for
# development. The profile names come from Signing.xcconfig.
def mac_signing(configuration, profile)
  if configuration == 'Release'
    {
      'CODE_SIGN_IDENTITY' => 'Developer ID Application',
      # Would add get-task-allow, which notarization rejects.
      'CODE_SIGN_INJECT_BASE_ENTITLEMENTS' => 'NO',
      'CODE_SIGN_STYLE' => 'Manual',
      'ENABLE_HARDENED_RUNTIME' => 'YES',
      'OTHER_CODE_SIGN_FLAGS' => '--timestamp',
      'PROVISIONING_PROFILE_SPECIFIER' => "$(#{profile})"
    }
  else
    {
      'CODE_SIGN_IDENTITY' => 'Apple Development',
      'CODE_SIGN_STYLE' => 'Automatic',
      'PROVISIONING_PROFILE_SPECIFIER' => ''
    }
  end
end

PLATFORMS = {
  'ios' => {
    deployment: { 'IPHONEOS_DEPLOYMENT_TARGET' => '15.0' },
    app_sources: SHARED + APP_ONLY,
    extension_sources: SHARED + PROVIDER,
    local_sources: [],
    other_files: %w[Info.plist PacketTunnel.entitlements],
    app_plists: %w[Runner.entitlements],
    product_type: 'com.apple.product-type.app-extension',
    file_type: 'wrapper.app-extension',
    product: 'PacketTunnel.appex',
    embed: { name: 'Embed App Extensions', dst_subfolder_spec: '13', dst_path: '' },
    app: lambda { |_|
      { 'CODE_SIGN_ENTITLEMENTS' => 'Runner/Runner.entitlements', 'DEAD_CODE_STRIPPING' => 'YES' }
    },
    extension: lambda { |_|
      {
        'APPLICATION_EXTENSION_API_ONLY' => 'YES',
        'CODE_SIGN_ENTITLEMENTS' => 'PacketTunnel/PacketTunnel.entitlements',
        'CODE_SIGN_STYLE' => 'Automatic',
        'LD_RUNPATH_SEARCH_PATHS' => [
          '$(inherited)', '@executable_path/Frameworks', '@executable_path/../../Frameworks'
        ],
        'PRODUCT_NAME' => '$(TARGET_NAME)'
      }
    }
  },
  'macos' => {
    deployment: { 'MACOSX_DEPLOYMENT_TARGET' => '12.0' },
    app_sources: SHARED - %w[Shared/ProfileStore.swift] + APP_ONLY + %w[Shared/SystemExtension.swift],
    extension_sources: SHARED + PROVIDER,
    local_sources: %w[PowerMonitor.swift main.swift],
    other_files: %w[Info.plist DebugProfile.entitlements Release.entitlements PacketTunnel-Bridging-Header.h],
    app_plists: [],
    product_type: 'com.apple.product-type.system-extension',
    file_type: 'wrapper.system-extension',
    # The system requires the bundle to be named after its identifier.
    product: "#{BUNDLE_ID}.systemextension",
    embed: {
      name: 'Embed System Extensions', dst_subfolder_spec: '16', dst_path: '$(SYSTEM_EXTENSIONS_FOLDER_PATH)'
    },
    app: ->(configuration) { mac_signing(configuration, 'MACOS_APP_PROFILE') },
    extension: lambda { |configuration|
      entitlements = configuration == 'Release' ? 'Release' : 'DebugProfile'
      {
        # Flutter puts the pods of the app into the settings of the whole project.
        'ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES' => 'NO',
        'FRAMEWORK_SEARCH_PATHS' => '',
        'OTHER_LDFLAGS' => '',
        'CODE_SIGN_ENTITLEMENTS' => "PacketTunnel/#{entitlements}.entitlements",
        'LD_RUNPATH_SEARCH_PATHS' => ['$(inherited)', '@executable_path/../Frameworks'],
        'PRODUCT_MODULE_NAME' => 'PacketTunnel',
        'PRODUCT_NAME' => '$(PRODUCT_BUNDLE_IDENTIFIER)',
        'SWIFT_OBJC_BRIDGING_HEADER' => 'PacketTunnel/PacketTunnel-Bridging-Header.h'
      }.merge(mac_signing(configuration, 'MACOS_EXTENSION_PROFILE'))
    }
  }
}.freeze

def group(parent, name, path)
  parent.children.find { |child| child.isa == 'PBXGroup' && child.display_name == name } ||
    parent.new_group(name, path)
end

def file(parent, path)
  parent.files.find { |child| child.path == path } || parent.new_reference(path)
end

def extension_target(project, platform)
  target = project.native_targets.find { |candidate| candidate.name == 'PacketTunnel' }
  return target if target

  target = project.new(Objects::PBXNativeTarget)
  target.name = target.product_name = 'PacketTunnel'
  target.product_type = platform[:product_type]
  product = project.products_group.new_reference(platform[:product], :built_products)
  product.include_in_index = '0'
  product.explicit_file_type = platform[:file_type]
  product.last_known_file_type = nil
  target.product_reference = product
  target.build_configuration_list = project.new(Objects::XCConfigurationList)
  target.build_configuration_list.default_configuration_name = 'Release'
  target.build_configuration_list.default_configuration_is_visible = '0'
  project.build_configurations.each do |configuration|
    added = project.new(Objects::XCBuildConfiguration)
    added.name = configuration.name
    target.build_configuration_list.build_configurations << added
  end
  [
    Objects::PBXSourcesBuildPhase,
    Objects::PBXFrameworksBuildPhase,
    Objects::PBXResourcesBuildPhase
  ].each { |phase| target.build_phases << project.new(phase) }
  project.targets << target
  target
end

def embed(app, extension, options)
  phase = app.copy_files_build_phases.find { |candidate| candidate.name == options[:name] }
  unless phase
    phase = app.new_copy_files_build_phase(options[:name])
    # Flutter's last script depends on the finished bundle. Copying after it would be a cycle.
    last_script = app.build_phases.rindex { |candidate| candidate.isa == 'PBXShellScriptBuildPhase' }
    app.build_phases.move(phase, last_script)
  end
  phase.dst_subfolder_spec = options[:dst_subfolder_spec]
  phase.dst_path = options[:dst_path]
  build_file = phase.add_file_reference(extension.product_reference, true)
  build_file.settings = { 'ATTRIBUTES' => ['RemoveHeadersOnCopy'] }
  app.add_dependency(extension)
end

PLATFORMS.each do |name, platform|
  project = Xcodeproj::Project.open(File.join(APP, name, 'Runner.xcodeproj'))
  app = project.native_targets.find { |target| target.name == 'Runner' }
  extension = extension_target(project, platform)

  apple = group(project.main_group, 'Tunnel', '../apple')
  local = group(project.main_group, 'PacketTunnel', 'PacketTunnel')
  add_sources = lambda do |target, parent, paths|
    paths.each { |path| target.source_build_phase.add_file_reference(file(parent, path), true) }
  end
  add_sources.call(app, apple, platform[:app_sources])
  add_sources.call(extension, apple, platform[:extension_sources])
  add_sources.call(extension, local, platform[:local_sources])
  platform[:other_files].each { |path| file(local, path) }
  platform[:app_plists].each { |path| file(project.main_group['Runner'], path) }
  framework = file(apple, FRAMEWORK)
  framework.last_known_file_type = 'wrapper.xcframework'
  [app, extension].each { |target| target.frameworks_build_phase.add_file_reference(framework, true) }

  xcconfig = file(local, 'PacketTunnel.xcconfig')
  project.build_configurations.each { |configuration| configuration.build_settings.merge!(platform[:deployment]) }
  app.build_configurations.each do |configuration|
    configuration.build_settings.merge!(platform[:app].call(configuration.name))
  end
  extension.build_configurations.each do |configuration|
    configuration.base_configuration_reference = xcconfig
    configuration.build_settings = EXTENSION.merge(platform[:extension].call(configuration.name))
    configuration.build_settings['SWIFT_OPTIMIZATION_LEVEL'] = '-Onone' if configuration.name == 'Debug'
  end

  embed(app, extension, platform[:embed])
  project.save
end
