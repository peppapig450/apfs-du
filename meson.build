project(
  'apfs-du',
  'cpp',
  version: '0.1.0',
  meson_version: '>=1.1.0',
  default_options: [
    'cpp_std=c++23',
    'warning_level=3',
    'werror=true',
  ],
)

if host_machine.system() != 'darwin'
  error('apfs-du requires macOS (darwin); got host system: ' + host_machine.system())
endif

if get_option('cpp_std') != 'c++23'
  error('apfs-du requires cpp_std=c++23; got: ' + get_option('cpp_std'))
endif

if get_option('warning_level') not in ['3', 'everything']
  error('apfs-du requires warning_level=3 (or everything); got: ' + get_option('warning_level'))
endif

if not get_option('werror')
  error('apfs-du requires werror=true')
endif

macos_deployment_flag = '-mmacosx-version-min=15.0'
# Undefine first because Meson injects -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST
# by default on libc++, which otherwise trips -Werror,-Wmacro-redefined.
libcpp_hardening_flags = [
  '-U_LIBCPP_HARDENING_MODE',
  '-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE',
]

add_project_arguments(
  macos_deployment_flag,
  libcpp_hardening_flags,
  language: 'cpp',
)

add_project_link_arguments(
  macos_deployment_flag,
  language: 'cpp',
)

src_inc   = include_directories('src')
tools_inc = include_directories('tools')

abi_smoke = executable(
  'apfsdu_abi_smoke',
  'tests/abi_smoke.cpp',
)

test('abi_smoke', abi_smoke)

unit_tests = {
  'unique_fd': 'tests/test_unique_fd.cpp',
  'byte_cursor': 'tests/test_byte_cursor.cpp',
  'checked_int': 'tests/test_checked_int.cpp',
}

foreach name, src : unit_tests
  exe = executable(
    'apfsdu_test_' + name,
    src,
    include_directories: src_inc,
  )
  test(name, exe, suite: 'unit')
endforeach

phase0_unit_tests = {
  'phase0_g1_guards': 'tests/test_phase0_g1_guards.cpp',
  'phase0_g2_decoder': 'tests/test_phase0_g2_decoder.cpp',
  'phase0_g5_boundary': 'tests/test_phase0_g5_boundary.cpp',
}

foreach name, src : phase0_unit_tests
  exe = executable(
    'apfsdu_test_' + name,
    src,
    include_directories: [src_inc, tools_inc],
  )
  test(name, exe, suite: 'unit')
endforeach

phase0_tools = {
  'phase0_probe': [
    'tools/phase0/phase0_probe.cpp',
    'tools/phase0/probe/common.cpp',
    'tools/phase0/probe/g1_atime.cpp',
    'tools/phase0/probe/g2_enumeration.cpp',
    'tools/phase0/probe/g5_firmlink.cpp',
  ],
  'clone_helper': 'tools/phase0/clone_helper.cpp',
  'fstatfs_sampler': 'tools/phase0/fstatfs_sampler.cpp',
  'setxattr_helper': 'tools/phase0/setxattr_helper.cpp',
}

foreach name, src : phase0_tools
  executable(
    name,
    src,
    include_directories: [src_inc, tools_inc],
  )
endforeach
