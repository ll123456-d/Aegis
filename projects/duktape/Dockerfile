FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool python3
RUN git clone --depth 1 https://github.com/svaarala/duktape /src/duktape
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
