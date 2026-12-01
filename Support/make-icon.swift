// Renders QuicksandSLS's app icon: an app window half-sunk in rippling
// quicksand (an app held in place by its sandbox).
//
//   swift Support/make-icon.swift Support/AppIcon.icns
//
// Draws every size as vectors (no downscaling), then packs them with iconutil.

import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

func rgb(_ hex: UInt32, _ a: CGFloat = 1) -> CGColor {
    CGColor(red: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255, alpha: a)
}

func linear(_ ctx: CGContext, _ colors: [CGColor], from: CGPoint, to: CGPoint) {
    let g = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB)!, colors: colors as CFArray, locations: nil)!
    ctx.drawLinearGradient(g, start: from, end: to, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
}

/// A sand dune band: a wavy top edge at `y` (amplitude `amp`, `waves` crests,
/// shifted by `phase`), filled down to the bottom of the tile.
func dune(y: CGFloat, amp: CGFloat, waves: CGFloat, phase: CGFloat, in r: CGRect) -> CGPath {
    let p = CGMutablePath()
    p.move(to: CGPoint(x: r.minX, y: r.minY))
    let steps = 120
    for i in 0...steps {
        let t = CGFloat(i) / CGFloat(steps)
        let x = r.minX + t * r.width
        let yy = y + amp * sin((t * waves + phase) * 2 * .pi) + amp * 0.35 * sin((t * waves * 2.3 + phase * 1.7) * 2 * .pi)
        p.addLine(to: CGPoint(x: x, y: yy))
    }
    p.addLine(to: CGPoint(x: r.maxX, y: r.minY))
    p.closeSubpath()
    return p
}

/// Draws the icon into a `size`×`size` context (y up, 1024-unit design grid).
func drawIcon(_ ctx: CGContext, size: CGFloat) {
    ctx.scaleBy(x: size / 1024, y: size / 1024)

    // macOS icon grid: an 824-pt rounded square, centered, with a soft shadow.
    let tile = CGRect(x: 100, y: 100, width: 824, height: 824)
    let tilePath = CGPath(roundedRect: tile, cornerWidth: 185, cornerHeight: 185, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 28, color: rgb(0x000000, 0.35))
    ctx.addPath(tilePath)
    ctx.setFillColor(rgb(0x16304F))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    // Dusk sky: deep at the top, lighter toward the horizon.
    linear(ctx, [rgb(0x142B4A), rgb(0x234A7A), rgb(0x3F78B3)],
           from: CGPoint(x: 512, y: tile.maxY), to: CGPoint(x: 512, y: 470))

    // Back dune.
    ctx.addPath(dune(y: 455, amp: 18, waves: 1.3, phase: 0.15, in: tile))
    ctx.clip()
    linear(ctx, [rgb(0xD9A24E), rgb(0xB9803A)], from: CGPoint(x: 512, y: 480), to: CGPoint(x: 512, y: 100))
    ctx.resetClip()
    ctx.addPath(tilePath)
    ctx.clip()

    // The app window, tilted and half sunk.
    ctx.saveGState()
    ctx.translateBy(x: 512, y: 455)
    ctx.rotate(by: -0.11)
    let win = CGRect(x: -205, y: -150, width: 410, height: 340)
    let winPath = CGPath(roundedRect: win, cornerWidth: 46, cornerHeight: 46, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -8), blur: 22, color: rgb(0x0A1A2E, 0.45))
    ctx.addPath(winPath)
    ctx.setFillColor(rgb(0xF7F9FC))
    ctx.fillPath()
    ctx.restoreGState()
    ctx.addPath(winPath)
    ctx.clip()
    linear(ctx, [rgb(0xFFFFFF), rgb(0xE6ECF4)], from: CGPoint(x: 0, y: win.maxY), to: CGPoint(x: 0, y: win.minY))
    // Title bar with the three window buttons.
    ctx.setFillColor(rgb(0xD5DEEA))
    ctx.fill(CGRect(x: win.minX, y: win.maxY - 70, width: win.width, height: 70))
    for (i, c) in [rgb(0xFF5F57), rgb(0xFEBC2E), rgb(0x28C840)].enumerated() {
        ctx.setFillColor(c)
        ctx.fillEllipse(in: CGRect(x: win.minX + 36 + CGFloat(i) * 46, y: win.maxY - 49, width: 28, height: 28))
    }
    // Content lines.
    ctx.setFillColor(rgb(0xB8C6D8))
    for (i, w) in [250.0, 300.0, 210.0].enumerated() {
        let r = CGRect(x: win.minX + 44, y: win.maxY - 125 - CGFloat(i) * 46, width: CGFloat(w), height: 22)
        ctx.addPath(CGPath(roundedRect: r, cornerWidth: 11, cornerHeight: 11, transform: nil))
        ctx.fillPath()
    }
    ctx.restoreGState()

    // Front dune swallowing the bottom of the window.
    let front = dune(y: 425, amp: 20, waves: 1.0, phase: 0.03, in: tile)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: 6), blur: 14, color: rgb(0x6B4420, 0.45))
    ctx.addPath(front)
    ctx.setFillColor(rgb(0xF0BE6A))
    ctx.fillPath()
    ctx.restoreGState()
    ctx.saveGState()
    ctx.addPath(front)
    ctx.clip()
    linear(ctx, [rgb(0xF6CD7F), rgb(0xE4A651), rgb(0xC88638)],
           from: CGPoint(x: 512, y: 450), to: CGPoint(x: 512, y: 100))

    // Swirl ripples where the window sinks in.
    for (i, r) in [(0, 330.0), (1, 250.0), (2, 175.0)] {
        let rect = CGRect(x: 512 - r, y: 392 - r * 0.2, width: r * 2, height: r * 0.4)
        ctx.addEllipse(in: rect)
        ctx.setStrokeColor(rgb(0xFFE6B3, 0.5 - Double(i) * 0.1))
        ctx.setLineWidth(8)
        ctx.strokePath()
        ctx.addEllipse(in: rect.offsetBy(dx: 0, dy: -7))
        ctx.setStrokeColor(rgb(0xA86E2C, 0.35))
        ctx.setLineWidth(6)
        ctx.strokePath()
    }
    // A lower dune for depth.
    ctx.addPath(dune(y: 210, amp: 16, waves: 1.6, phase: 0.3, in: tile))
    ctx.setFillColor(rgb(0xC98A3C, 0.55))
    ctx.fillPath()
    ctx.restoreGState()

    // Glassy rim.
    ctx.restoreGState()
    ctx.addPath(tilePath)
    ctx.setStrokeColor(rgb(0xFFFFFF, 0.12))
    ctx.setLineWidth(3)
    ctx.strokePath()
}

func png(size: Int, to url: URL) {
    let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.interpolationQuality = .high
    drawIcon(ctx, size: CGFloat(size))
    let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
    CGImageDestinationFinalize(dest)
}

let out = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.icns")
let iconset = FileManager.default.temporaryDirectory.appendingPathComponent("AppIcon-\(getpid()).iconset")
try? FileManager.default.removeItem(at: iconset)
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    png(size: base, to: iconset.appendingPathComponent("icon_\(base)x\(base).png"))
    png(size: base * 2, to: iconset.appendingPathComponent("icon_\(base)x\(base)@2x.png"))
}
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", "-o", out.path, iconset.path]
try p.run()
p.waitUntilExit()
if CommandLine.arguments.count > 2 {
    // Optional: also save a 1024 px PNG preview.
    png(size: 1024, to: URL(fileURLWithPath: CommandLine.arguments[2]))
}
try? FileManager.default.removeItem(at: iconset)
print(p.terminationStatus == 0 ? "Wrote \(out.path)" : "iconutil failed")
exit(p.terminationStatus)
