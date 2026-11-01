FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool bison re2c libxml2-dev libsqlite3-dev libssl-dev
RUN git clone --depth 1 https://github.com/php/php-src /src/php-src
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
