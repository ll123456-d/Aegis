FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool libpicotls-dev
RUN git clone --depth 1 https://github.com/private-octopus/picoquic /src/picoquic
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
