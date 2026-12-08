# Use Ubuntu 24.04 which has modern OpenSSL support
FROM ubuntu:24.04

# Install build tools and OpenSSL development files
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy the source code
COPY . .

# Build the project
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && \
    cmake --build build

# Run the threshold demo by default
CMD ["./build/void_cipher", "--v7-mpc-demo"]