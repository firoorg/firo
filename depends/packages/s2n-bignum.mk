package=s2n-bignum
$(package)_version=662afc22c16f59e8c75d58b126958dc07be496a3
$(package)_download_path=https://github.com/awslabs/s2n-bignum/archive
$(package)_download_file=$($(package)_version).tar.gz
$(package)_file_name=$(package)-$($(package)_version).tar.gz
$(package)_sha256_hash=471a21caa2040db0ba88efe1d9a90b18c64507a441623b2a47b43028680fd959
$(package)_patches=build.mk windows-coff-directives.patch

define $(package)_set_vars
  $(package)_arch_dir_x86_64=x86
  $(package)_arch_dir_aarch64=arm
  $(package)_cppflags_mingw32=-DWINDOWS_ABI=1
endef

define $(package)_preprocess_cmds
  patch -p1 < $($(package)_patch_dir)/windows-coff-directives.patch
endef

define $(package)_build_cmds
  $(MAKE) -C $($(package)_arch_dir_$(host_arch)) -f Makefile -f $($(package)_patch_dir)/build.mk \
    CC="$($(package)_cc)" AR="$($(package)_ar)" \
    CPPFLAGS="$($(package)_cppflags)" CFLAGS="$($(package)_cflags)" \
    libs2nbignum-host.a
endef

define $(package)_stage_cmds
  mkdir -p $($(package)_staging_prefix_dir)/lib $($(package)_staging_prefix_dir)/include && \
  cp $($(package)_arch_dir_$(host_arch))/libs2nbignum-host.a $($(package)_staging_prefix_dir)/lib/libs2nbignum.a && \
  cp include/s2n-bignum.h $($(package)_staging_prefix_dir)/include/
endef
