FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool libmpg123-dev libvorbis-dev libogg-dev libopus-dev
RUN git clone --depth 1 https://github.com/vgmstream/vgmstream /src/vgmstream
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
