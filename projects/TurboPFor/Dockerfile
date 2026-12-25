FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool
RUN git clone --depth 1 https://github.com/powturbo/TurboPFor-Integer-Compression /src/TurboPFor
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
