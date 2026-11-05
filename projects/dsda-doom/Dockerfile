FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool libsdl2-dev libsdl2-mixer-dev
RUN git clone --depth 1 https://github.com/dsda-org/dsda-doom /src/dsda-doom
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
