FROM php:8.2-apache

# ── System dependencies ───────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
        libsqlite3-dev \
        libssl-dev \
        libonig-dev \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# ── PHP extensions ────────────────────────────────────────────────────────────
RUN docker-php-ext-install \
        pdo \
        pdo_sqlite \
        pdo_mysql \
        opcache

# ── Apache: enable mod_rewrite and mod_headers ────────────────────────────────
RUN a2enmod rewrite headers expires deflate

# ── PHP configuration ─────────────────────────────────────────────────────────
COPY docker/php.ini /usr/local/etc/php/conf.d/simplesecrets.ini

# ── Apache virtual host ───────────────────────────────────────────────────────
COPY docker/apache.conf /etc/apache2/sites-available/000-default.conf

# ── Application files ─────────────────────────────────────────────────────────
COPY . /var/www/html/
WORKDIR /var/www/html

# ── Data directory: writable by www-data ──────────────────────────────────────
RUN mkdir -p /var/www/html/data \
    && chown -R www-data:www-data /var/www/html/data \
    && chmod 750 /var/www/html/data

# ── Ensure www-data can write logs ────────────────────────────────────────────
RUN chown -R www-data:www-data /var/www/html \
    && find /var/www/html -type f -name "*.php" -exec chmod 644 {} \; \
    && find /var/www/html -type d -exec chmod 755 {} \; \
    && chmod 750 /var/www/html/data

EXPOSE 80
