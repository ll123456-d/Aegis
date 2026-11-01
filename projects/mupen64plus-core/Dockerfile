FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool libsdl2-dev
RUN git clone --depth 1 https://github.com/mupen64plus/mupen64plus-core /src/mupen64plus-core
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
