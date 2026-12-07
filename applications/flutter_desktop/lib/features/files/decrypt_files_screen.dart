import 'package:flutter/material.dart';

import '../../core/engine/engine_controller.dart';
import 'file_operation_screen.dart';

class DecryptFilesScreen extends StatelessWidget {
  const DecryptFilesScreen({super.key, required this.engineController});

  final EngineController engineController;

  @override
  Widget build(BuildContext context) {
    return FileOperationScreen(
      mode: FileOperationMode.decryptFile,
      engineController: engineController,
    );
  }
}
