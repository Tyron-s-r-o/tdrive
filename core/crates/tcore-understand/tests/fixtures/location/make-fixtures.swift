// SPDX-License-Identifier: Apache-2.0
// Writes the location fixtures (run: swiftc -o /tmp/mk make-fixtures.swift && /tmp/mk .).
// ImageIO writes the stills (EXIF GPS), AVFoundation the QuickTime movies (mdta ISO 6709 key).
// The other two come from ffmpeg 8:
//   gps-xyz.mov: ffmpeg -f lavfi -i color=c=orange:s=32x24:d=0.3 -c:v libx264 -preset ultrafast \
//                -metadata location="-33.8568+151.2153/" -f mov gps-xyz.mov   (udta/©xyz)
//   nogps.mp4:   the same without -metadata, -f mp4 (moov after mdat)
import Foundation
import ImageIO
import CoreGraphics
import UniformTypeIdentifiers
import AVFoundation
import CoreMedia
import CoreVideo

let out = CommandLine.arguments[1]
func image(_ w: Int, _ h: Int) -> CGImage {
    let cs = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.setFillColor(CGColor(red: 1, green: 0.35, blue: 0.12, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
    ctx.setFillColor(CGColor(red: 0.1, green: 0.1, blue: 0.1, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: w/2, height: h/2))
    return ctx.makeImage()!
}
func write(_ name: String, _ type: UTType, gps: [CFString: Any]?) {
    let url = URL(fileURLWithPath: out + "/" + name)
    let d = CGImageDestinationCreateWithURL(url as CFURL, type.identifier as CFString, 1, nil)!
    var props: [CFString: Any] = [kCGImageDestinationLossyCompressionQuality: 0.5]
    if let gps { props[kCGImagePropertyGPSDictionary] = gps }
    CGImageDestinationAddImage(d, image(64, 48), props as CFDictionary)
    precondition(CGImageDestinationFinalize(d), name)
}
// Bratislava castle (N, E) with altitude; Rio (S, W) without.
let bratislava: [CFString: Any] = [kCGImagePropertyGPSLatitude: 48.142, kCGImagePropertyGPSLatitudeRef: "N", kCGImagePropertyGPSLongitude: 17.1, kCGImagePropertyGPSLongitudeRef: "E", kCGImagePropertyGPSAltitude: 212.5, kCGImagePropertyGPSAltitudeRef: 0]
let rio: [CFString: Any] = [kCGImagePropertyGPSLatitude: 22.9519, kCGImagePropertyGPSLatitudeRef: "S", kCGImagePropertyGPSLongitude: 43.2105, kCGImagePropertyGPSLongitudeRef: "W"]
write("gps.jpg", .jpeg, gps: bratislava)
write("gps.heic", .heic, gps: bratislava)
write("gps-sw.heic", .heic, gps: rio)
write("gps.png", .png, gps: rio)
write("gps.tiff", .tiff, gps: rio)
write("nogps.jpg", .jpeg, gps: nil)
write("nogps.heic", .heic, gps: nil)

// A QuickTime movie with the iPhone's location key (mdta), written by AVFoundation.
func movie(_ name: String, location: String?) async throws {
    let url = URL(fileURLWithPath: out + "/" + name)
    try? FileManager.default.removeItem(at: url)
    let w = try AVAssetWriter(outputURL: url, fileType: .mov)
    if let location {
        let item = AVMutableMetadataItem()
        item.identifier = .quickTimeMetadataLocationISO6709
        item.value = location as NSString
        item.dataType = kCMMetadataBaseDataType_UTF8 as String
        w.metadata = [item]
    }
    let input = AVAssetWriterInput(mediaType: .video, outputSettings: [AVVideoCodecKey: AVVideoCodecType.h264, AVVideoWidthKey: 64, AVVideoHeightKey: 48])
    let adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: input, sourcePixelBufferAttributes: nil)
    w.add(input)
    w.startWriting(); w.startSession(atSourceTime: .zero)
    for i in 0..<3 {
        var pb: CVPixelBuffer?
        CVPixelBufferCreate(nil, 64, 48, kCVPixelFormatType_32BGRA, nil, &pb)
        CVPixelBufferLockBaseAddress(pb!, [])
        memset(CVPixelBufferGetBaseAddress(pb!), Int32(40 * i), CVPixelBufferGetDataSize(pb!))
        CVPixelBufferUnlockBaseAddress(pb!, [])
        while !input.isReadyForMoreMediaData { try await Task.sleep(for: .milliseconds(10)) }
        adaptor.append(pb!, withPresentationTime: CMTime(value: CMTimeValue(i), timescale: 10))
    }
    input.markAsFinished()
    await w.finishWriting()
    precondition(w.status == .completed, "\(name) \(String(describing: w.error))")
}
try await movie("gps-mdta.mov", location: "+48.1486+017.1077+140.000/")
try await movie("nogps.mov", location: nil)
print("ok")
