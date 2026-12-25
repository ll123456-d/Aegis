FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y cmake make g++ pkg-config autoconf automake libtool usbmuxd libplist-dev libusbmuxd-dev libssl-dev
RUN git clone --depth 1 https://github.com/libimobiledevice/libimobiledevice /src/libimobiledevice
COPY build.sh $SRC/
COPY harness.* $SRC/
WORKDIR $SRC
