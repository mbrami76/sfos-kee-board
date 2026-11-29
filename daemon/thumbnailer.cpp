// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "thumbnailer.h"

#include <QBuffer>
#include <QByteArray>
#include <QImage>
#include <QImageReader>

#include <string.h>

namespace keeboard {

core::Bytes makeThumbnail(const core::Bytes &encoded)
{
    if (encoded.empty() || encoded.size() > size_t(kMaxIconBytes))
        return core::Bytes();
    QByteArray raw(reinterpret_cast<const char *>(encoded.data()), int(encoded.size()));
    QBuffer in(&raw);
    if (!in.open(QIODevice::ReadOnly))
        return core::Bytes();
    QImageReader reader(&in);
    // The size is read from the header, before any pixel memory is allocated.
    const QSize size = reader.size();
    if (size.isValid() && (size.width() > kMaxIconSide || size.height() > kMaxIconSide))
        return core::Bytes();
    QImage img = reader.read();
    if (img.isNull() || img.width() > kMaxIconSide || img.height() > kMaxIconSide)
        return core::Bytes();

    QImage out(kThumbnailSize, kThumbnailSize, QImage::Format_ARGB32);
    out.fill(Qt::transparent);
    const QImage scaled = img.scaled(kThumbnailSize, kThumbnailSize, Qt::KeepAspectRatio, Qt::SmoothTransformation)
                              .convertToFormat(QImage::Format_ARGB32);
    // Copied row by row: no painter, so nothing here needs a display or fonts.
    const int x0 = (kThumbnailSize - scaled.width()) / 2, y0 = (kThumbnailSize - scaled.height()) / 2;
    for (int y = 0; y < scaled.height(); ++y)
        memcpy(out.scanLine(y0 + y) + x0 * 4, scaled.constScanLine(y), size_t(scaled.width()) * 4);

    QByteArray png;
    QBuffer sink(&png);
    if (!sink.open(QIODevice::WriteOnly) || !out.save(&sink, "PNG"))
        return core::Bytes();
    return core::Bytes(png.constData(), png.constData() + png.size());
}

}  // namespace keeboard
