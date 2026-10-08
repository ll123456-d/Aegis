FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool
RUN git clone --depth 1 https://gitlab.freedesktop.org/poppler/poppler /src/poppler
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
