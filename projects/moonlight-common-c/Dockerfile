FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool curl ca-certificates
RUN git clone --depth 1 https://github.com/moonlight-stream/moonlight-common-c /src/moonlight-common-c
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
