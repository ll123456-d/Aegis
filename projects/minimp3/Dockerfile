FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool
RUN git clone --depth 1 https://github.com/lieff/minimp3 /src/minimp3
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
