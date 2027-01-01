package=bls24
$(package)_version=9ec3860aab3933478407a710ec7b3d1a59cf7c0a
$(package)_download_path=https://github.com/dashpay/bls24/archive
$(package)_download_file=$($(package)_version).tar.gz
$(package)_file_name=$(package)-$($(package)_download_file)
$(package)_sha256_hash=a36b012e7cbc4540dde5e8b65b0973a4f4a4b46c591101cc48637b1b54fd37fe

define $(package)_set_vars
  $(package)_config_opts=-DCMAKE_BUILD_TYPE=None -DBLS24_BUILD_TESTS=OFF
  $(package)_cflags+=-ffile-prefix-map=$($(package)_extract_dir)=/usr
  $(package)_cxxflags+=-ffile-prefix-map=$($(package)_extract_dir)=/usr
endef

define $(package)_config_cmds
  $($(package)_cmake) -S . -B .
endef

define $(package)_build_cmds
  $(MAKE)
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install
endef
