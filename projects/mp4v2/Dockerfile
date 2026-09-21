FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool zlib1g-dev
RUN git clone --depth 1 https://github.com/TechSmith/mp4v2 /src/mp4v2
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
