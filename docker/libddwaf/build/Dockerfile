ARG MUSL_BUILD_ENV_IMAGE=docker.io/datadog/musl-build-env:1.0.5

FROM ${MUSL_BUILD_ENV_IMAGE} AS truststore

RUN apk upgrade --no-cache ca-certificates ca-certificates-bundle

FROM truststore AS libddwaf_build

COPY . /libddwaf

RUN cmake -S /libddwaf -B /build \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_TOOLCHAIN_FILE=/usr/local/share/musl/Toolchain.cmake \
    -DLIBDDWAF_BUNDLE_LIBM_IN_DSO=ON \
    -DLIBDDWAF_ENABLE_LTO=ON

RUN cmake --build /build --verbose --parallel $(nproc) \
    --target libddwaf_shared libddwaf_static waf_test waf_validator
RUN cd /libddwaf/tests && /build/tests/waf_test
RUN cd /libddwaf/validator && /build/validator/waf_validator

RUN cp /usr/lib/libc++.a /usr/lib/libc++abi.a /usr/lib/libunwind.a /build

# Add libc++ and relevant libraries to the archive
RUN cd /build && \
    printf "create libddwaf-combined.a\naddlib libddwaf.a\naddlib libc++.a\naddlib libc++abi.a\naddlib libunwind.a\nsave\nend" | llvm-ar -M && \
    mv libddwaf-combined.a libddwaf.a

# Redirect the bundled C++ runtime's aligned_alloc calls to
# src/compat/aligned_alloc.c, as -Wl,--wrap=aligned_alloc does for the shared
# library. objcopy renames by original name, so the two renamings don't chain.
# (libddwaf.a's own __cxa_atexit references were already renamed by the build,
# see cmake/static.cmake; this must not rename them again.)
RUN llvm-objcopy \
    --redefine-sym aligned_alloc=__wrap_aligned_alloc \
    --redefine-sym __real_aligned_alloc=aligned_alloc \
    /build/libddwaf.a

# Strip archive
RUN strip -x -S /build/libddwaf.a -o /build/libddwaf.a.stripped

RUN cmake --build /build --verbose --parallel $(nproc) --target package && \
    cd /build && \
    new_name=$(ls libddwaf-*.tar.gz | head -n1 | sed -e "s/\(libddwaf-[\.0-9]*\(-\(alpha\|beta\|rc\)[0-9]\)\?\)-linux-\([_a-zA-Z0-9]*\)\(-[a-zA-Z0-9]*\)\?\.tar.gz/\1-\4-linux-musl\5.tar.gz/g") ; \
    mv libddwaf-*.tar.gz "$new_name"

FROM scratch
COPY --from=libddwaf_build /build/*.tar.gz /
